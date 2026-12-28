"""Root-cause correlation engine for ServiceDoctor."""

from __future__ import annotations

import dataclasses
from typing import Any

from .utils import format_duration


@dataclasses.dataclass
class Diagnosis:
    code: str
    severity: str  # ok | info | warn | critical
    confidence: str  # high | medium | low
    title: str
    explanation: str
    actions: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def diagnose_overview(overview: dict[str, Any], oom_events: list[str] | None = None) -> list[Diagnosis]:
    """Summarize system-wide systemd health, failed units, flapping services, and OOM events."""
    findings: list[Diagnosis] = []
    oom = oom_events or []
    failed = overview.get("failed_units") or []
    flapping = overview.get("flapping_services") or []
    sys_state = overview.get("system_state", "unknown")

    if failed:
        names = ", ".join(u["unit"] for u in failed[:5])
        findings.append(
            Diagnosis(
                code="FAILED_UNITS_PRESENT",
                severity="critical",
                confidence="high",
                title=f"{len(failed)} failed systemd unit(s) detected",
                explanation=f"System state is '{sys_state}'. Failed unit(s): {names}.",
                actions=[
                    f"Run deep diagnostics: sdr diagnose {failed[0]['unit']}",
                    "Reset cleared failures with: sudo systemctl reset-failed",
                ],
            )
        )
    elif sys_state == "degraded":
        findings.append(
            Diagnosis(
                code="SYSTEM_DEGRADED",
                severity="warn",
                confidence="high",
                title="systemd reports system state 'degraded'",
                explanation="One or more units failed previously; inspect both system and --user scopes.",
                actions=["Check failed units: systemctl --failed && systemctl --user --failed"],
            )
        )

    if flapping:
        names = ", ".join(f"{s['id']} ({s['n_restarts']}x)" for s in flapping[:5])
        is_crit = any(s.get("sub_state") == "auto-restart" or (s.get("n_restarts") or 0) >= 3 for s in flapping)
        findings.append(
            Diagnosis(
                code="FLAPPING_SERVICES_DETECTED",
                severity="critical" if is_crit else "warn",
                confidence="high",
                title=f"{len(flapping)} service(s) restarted or flapping",
                explanation=f"Services with restart activity: {names}.",
                actions=[f"Inspect top offender: sdr diagnose {flapping[0]['id']}"],
            )
        )

    if oom:
        findings.append(
            Diagnosis(
                code="KERNEL_OOM_EVENTS",
                severity="warn",
                confidence="high",
                title=f"{len(oom)} recent kernel OOM killer event(s) found",
                explanation="Linux killed one or more processes due to memory exhaustion.",
                actions=[
                    "Inspect kernel OOM log: journalctl -k | grep -iE 'oom-kill|killed process' | tail -n 20",
                    "Check memory/swap usage with `free -h` and `top`.",
                ],
            )
        )

    if not findings:
        findings.append(
            Diagnosis(
                code="HEALTHY",
                severity="ok",
                confidence="high",
                title=f"All systemd units healthy (state: {sys_state})",
                explanation="No failed units, active restart loops, or recent kernel OOM kills detected.",
                actions=[],
            )
        )

    return findings


def diagnose_unit(
    details: dict[str, Any],
    journal: dict[str, Any],
    port_check: dict[str, Any],
    path_check: dict[str, Any],
    verify: dict[str, Any],
    config_check: dict[str, Any],
) -> list[Diagnosis]:
    """Correlate unit properties, journal signatures, port conflicts, paths, and config checks."""
    unit = details.get("id", "<unit>")
    load_state = details.get("load_state", "")
    active_state = details.get("active_state", "")
    sub_state = details.get("sub_state", "")
    result = details.get("result", "")
    exec_status = details.get("exec_main_status")
    n_restarts = int(details.get("n_restarts") or 0)

    if load_state == "not-found":
        return [
            Diagnosis(
                code="UNIT_NOT_FOUND",
                severity="critical",
                confidence="high",
                title=f"Unit '{unit}' was not found",
                explanation="systemd has no unit file loaded under that name in the selected scope.",
                actions=[
                    "List matching units: systemctl list-unit-files | grep -i <name>",
                    "If it is a user service, retry with `--user`.",
                ],
            )
        ]

    findings: list[Diagnosis] = []
    j_codes = {f.get("code") for f in (journal.get("findings") or [])}

    # 1. Port conflicts
    conflicts = port_check.get("conflicts") or []
    if conflicts or "PORT_IN_USE" in j_codes:
        conflict_desc = ", ".join(
            f"port {c['port']} ({c.get('process') or 'unknown'} PID {c.get('pid') or '?'})"
            for c in conflicts[:3]
        )
        findings.append(
            Diagnosis(
                code="PORT_CONFLICT",
                severity="critical",
                confidence="high",
                title=f"Port conflict detected for '{unit}'",
                explanation=(
                    f"Required port already in use: {conflict_desc}."
                    if conflict_desc
                    else "Journal reports 'Address already in use' when binding a socket."
                ),
                actions=[
                    "Inspect listening sockets: sudo ss -tulpn",
                    "Stop the conflicting service or reconfigure the listening port.",
                ],
            )
        )

    # 2. OOM kill
    if result == "oom-kill" or "OOM_KILLED" in j_codes:
        findings.append(
            Diagnosis(
                code="OOM_KILLED",
                severity="critical",
                confidence="high",
                title=f"'{unit}' was terminated by the OOM killer / SIGKILL",
                explanation="systemd Result or journal logs indicate out-of-memory termination.",
                actions=[
                    "Review memory limit/usage (`MemoryMax`, `free -h`, `journalctl -k`).",
                    "Investigate memory leaks or add swap / RAM before restarting.",
                ],
            )
        )

    # 3. Config syntax error
    if config_check.get("status") == "fail" or "CONFIG_ERROR" in j_codes:
        cmd_hint = config_check.get("command") or "service config validator"
        findings.append(
            Diagnosis(
                code="CONFIG_SYNTAX_ERROR",
                severity="critical",
                confidence="high",
                title=f"Configuration error detected for '{unit}'",
                explanation=f"Validation via `{cmd_hint}` failed or journal reported a config syntax error.",
                actions=[
                    f"Re-run validation: sudo {cmd_hint}" if config_check.get("command") else f"Inspect config files referenced by `{unit}`.",
                    f"After fixing, reload/restart: sudo systemctl restart {unit}",
                ],
            )
        )

    # 4. Missing binary or WorkingDirectory
    path_issues = path_check.get("issues") or []
    missing_issues = [i for i in path_issues if i["kind"] in {"missing_binary", "missing_workdir"}]
    if exec_status == 203 or missing_issues or "FILE_NOT_FOUND" in j_codes:
        detail = "; ".join(f"{i['detail']}: {i['path']}" for i in missing_issues)
        findings.append(
            Diagnosis(
                code="MISSING_BINARY_OR_PATH",
                severity="critical",
                confidence="high",
                title=f"Missing executable, working directory, or file for '{unit}'",
                explanation=detail or "systemd reported status=203/EXEC or 'No such file or directory'.",
                actions=[
                    f"Inspect unit file ExecStart/WorkingDirectory: systemctl cat {unit}",
                    "Reinstall the package or fix the typoed path in the unit drop-in.",
                ],
            )
        )

    # 5. Permission denied
    perm_issues = [i for i in path_issues if i["kind"] == "not_executable"]
    if perm_issues or "PERMISSION_DENIED" in j_codes:
        detail = "; ".join(f"{i['detail']}: {i['path']}" for i in perm_issues)
        findings.append(
            Diagnosis(
                code="PERMISSION_DENIED",
                severity="critical",
                confidence="high",
                title=f"Permission error detected for '{unit}'",
                explanation=detail or "Journal reports Permission denied / EACCES / EPERM.",
                actions=[
                    "Check file ownership/permissions (and `namei -l <path>`) for the service User.",
                    "If SELinux/AppArmor is enforcing, check audit logs (`ausearch` / `aa-status`).",
                ],
            )
        )

    # 6. Start-limit-hit
    if result == "start-limit-hit" or "START_LIMIT_HIT" in j_codes:
        findings.append(
            Diagnosis(
                code="START_LIMIT_HIT",
                severity="critical",
                confidence="high",
                title=f"'{unit}' hit systemd's start-rate limit",
                explanation="systemd halted automatic restarts because the unit crashed repeatedly in a short window.",
                actions=[
                    "Fix the underlying root cause first, then clear the limit:",
                    f"sudo systemctl reset-failed {unit} && sudo systemctl start {unit}",
                ],
            )
        )

    # 7. Timeout
    if result == "timeout" or "TIMEOUT" in j_codes:
        findings.append(
            Diagnosis(
                code="TIMEOUT_EXCEEDED",
                severity="critical",
                confidence="high",
                title=f"'{unit}' timed out during start or stop",
                explanation="The process did not become ready (or exit cleanly) within systemd's configured timeout.",
                actions=[
                    f"Review full logs: journalctl -u {unit} -n 100 --no-pager",
                    "Check slow dependencies, network mounts, or hung locks.",
                ],
            )
        )

    # 8. Dependency or Condition failure
    if (
        details.get("condition_result") == "no"
        or details.get("assert_result") == "no"
        or "DEPENDENCY_FAILED" in j_codes
    ):
        findings.append(
            Diagnosis(
                code="DEPENDENCY_OR_CONDITION_FAILED",
                severity="warn",
                confidence="high",
                title=f"Condition, assertion, or dependency prevented '{unit}' from running",
                explanation="A Condition*/Assert* check returned 'no' or a required dependency failed.",
                actions=[f"Inspect conditions and dependencies: systemctl status {unit} && systemctl list-dependencies {unit}"],
            )
        )

    # 9. systemd-analyze verify errors
    if verify.get("status") == "fail":
        findings.append(
            Diagnosis(
                code="UNIT_VERIFY_ERROR",
                severity="warn",
                confidence="high",
                title=f"Unit file verification failed for '{unit}'",
                explanation="`systemd-analyze verify` reported structural or dependency errors.",
                actions=[f"Inspect unit file: systemd-analyze verify {details.get('fragment_path') or unit}"],
            )
        )

    # 10. Flapping / frequent restarts
    if n_restarts >= 3 or sub_state == "auto-restart":
        findings.append(
            Diagnosis(
                code="FLAPPING_SERVICE",
                severity="warn",
                confidence="high",
                title=f"'{unit}' is flapping (NRestarts={n_restarts}, sub={sub_state})",
                explanation="Repeated automatic restarts indicate an intermittent crash or unresolved fault.",
                actions=[f"Monitor live transitions: sdr watch"],
            )
        )

    # 11. Generic fallback if failed without a more specific signature
    if active_state == "failed" and not any(d.severity == "critical" for d in findings):
        findings.append(
            Diagnosis(
                code="UNIT_FAILED",
                severity="critical",
                confidence="medium",
                title=f"'{unit}' is in failed state (result={result}, exit={exec_status})",
                explanation="Unit failed, but no specific error signature matched in the recent journal excerpt.",
                actions=[
                    f"Inspect full logs: sudo journalctl -u {unit} -b --no-pager",
                    f"View unit definition: systemctl cat {unit}",
                ],
            )
        )

    if not findings:
        findings.append(
            Diagnosis(
                code="HEALTHY",
                severity="ok",
                confidence="high",
                title=f"Unit '{unit}' is {active_state}/{sub_state} with no detected faults",
                explanation="Properties, journal excerpts, ports, and paths look healthy.",
                actions=[],
            )
        )

    return findings


def diagnose_boot(boot: dict[str, Any], warn_sec: float = 5.0) -> list[Diagnosis]:
    """Highlight slow wait-online delays or slow critical-chain units."""
    findings: list[Diagnosis] = []
    blame = boot.get("blame") or []
    chain = boot.get("critical_chain") or []

    for item in blame:
        unit = item.get("unit", "")
        dur = float(item.get("duration_s") or 0.0)
        if unit in {"NetworkManager-wait-online.service", "systemd-networkd-wait-online.service"} and dur >= warn_sec:
            findings.append(
                Diagnosis(
                    code="BOOT_SLOW_WAIT_ONLINE",
                    severity="warn",
                    confidence="high",
                    title=f"{unit} added {format_duration(dur)} during boot",
                    explanation="Wait-online services block boot until network interfaces report fully connected.",
                    actions=[
                        "Only keep it enabled if boot-time services strictly require full network availability.",
                        f"Inspect dependents: systemctl list-dependencies --reverse {unit}",
                    ],
                )
            )

    slow_chain = [
        node
        for node in chain
        if (node.get("delta_s") or 0.0) >= warn_sec
        and not node.get("unit", "").endswith(".target")
    ]
    if slow_chain:
        worst = max(slow_chain, key=lambda n: n.get("delta_s") or 0.0)
        findings.append(
            Diagnosis(
                code="BOOT_SLOW_CRITICAL_UNIT",
                severity="warn",
                confidence="high",
                title=f"Critical-chain bottleneck: {worst['unit']} (+{format_duration(worst['delta_s'])})",
                explanation="Unlike `blame` (which includes parallel background jobs), this unit directly delayed reaching the boot target.",
                actions=[f"Inspect unit timing/logs: sdr diagnose {worst['unit']}"],
            )
        )

    if not findings:
        total = (boot.get("summary") or {}).get("total_s")
        findings.append(
            Diagnosis(
                code="BOOT_HEALTHY",
                severity="ok",
                confidence="high",
                title=f"No major boot-time bottlenecks >= {warn_sec:g}s detected",
                explanation=(
                    f"Total boot time: {format_duration(total)}."
                    if total is not None
                    else "Boot timing looks normal."
                ),
                actions=[],
            )
        )

    return findings
