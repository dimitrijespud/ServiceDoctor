"""Journal forensics, OOM detection, port conflict analysis, path checks, and config validation."""

from __future__ import annotations

import os
import re
from typing import Any

from .units import extract_exec_binary
from .utils import find_bin, run_cmd

PORT_NUM_RE = re.compile(r"(?:port|:)\s*(\d{1,5})\b", re.IGNORECASE)
SS_PID_RE = re.compile(r'\("([^"]+)",pid=(\d+),')

JOURNAL_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PORT_IN_USE",
        re.compile(
            r"(address already in use|bind\([^)]*\)\s*(?:to\s+\S+\s+)?failed|cannot bind|port\s+\d+.*in use)",
            re.IGNORECASE,
        ),
        "Another process is already bound to the socket/port this service needs.",
    ),
    (
        "OOM_KILLED",
        re.compile(
            r"(out of memory|oom-kill|killed process|status=9/KILL|result 'oom-kill')",
            re.IGNORECASE,
        ),
        "Process was terminated by the kernel OOM killer or SIGKILL.",
    ),
    (
        "PERMISSION_DENIED",
        re.compile(
            r"(permission denied|operation not permitted|\bEACCES\b|\bEPERM\b)",
            re.IGNORECASE,
        ),
        "Insufficient file, socket, or capability permissions.",
    ),
    (
        "FILE_NOT_FOUND",
        re.compile(
            r"(no such file or directory|failed to locate executable|status=203/EXEC|\bENOENT\b)",
            re.IGNORECASE,
        ),
        "Executable, config file, or working directory is missing.",
    ),
    (
        "CONFIG_ERROR",
        re.compile(
            r"(syntax error|invalid configuration|configuration file .* test failed|"
            r"unexpected token|bad configuration option|emerg.*unknown directive)",
            re.IGNORECASE,
        ),
        "Service configuration contains a syntax or directive error.",
    ),
    (
        "START_LIMIT_HIT",
        re.compile(r"(start request repeated too quickly|start-limit-hit)", re.IGNORECASE),
        "systemd stopped retrying because the service hit its start-rate limit.",
    ),
    (
        "TIMEOUT",
        re.compile(r"(start operation timed out|timed out waiting|result 'timeout')", re.IGNORECASE),
        "Service exceeded its systemd startup or shutdown timeout.",
    ),
    (
        "DEPENDENCY_FAILED",
        re.compile(r"(dependency failed for|job .* failed with result 'dependency')", re.IGNORECASE),
        "A required dependency unit failed before this service could start.",
    ),
)

KNOWN_SERVICE_PORTS: dict[str, tuple[int, ...]] = {
    "nginx": (80, 443),
    "apache2": (80, 443),
    "httpd": (80, 443),
    "sshd": (22,),
    "ssh": (22,),
    "cups": (631,),
    "cupsd": (631,),
    "smbd": (445, 139),
    "postgresql": (5432,),
    "mysql": (3306,),
    "mariadb": (3306,),
    "redis": (6379,),
    "redis-server": (6379,),
    "haproxy": (80, 443),
    "named": (53,),
    "bind9": (53,),
}

CONFIG_VALIDATORS: dict[str, list[str]] = {
    "nginx": ["nginx", "-t"],
    "ssh": ["sshd", "-t"],
    "sshd": ["sshd", "-t"],
    "apache2": ["apachectl", "configtest"],
    "httpd": ["apachectl", "configtest"],
    "cups": ["cupsd", "-t"],
    "cupsd": ["cupsd", "-t"],
    "smbd": ["testparm", "-s"],
    "samba": ["testparm", "-s"],
    "named": ["named-checkconf"],
    "bind9": ["named-checkconf"],
    "haproxy": ["haproxy", "-c", "-f", "/etc/haproxy/haproxy.conf"],
}

PERMISSION_DENIED_MARKERS = (
    "permission denied",
    "cannot open",
    "must be root",
    "unable to open",
    "could not load",
    "operation not permitted",
)


def classify_journal_lines(lines: list[str]) -> list[dict[str, Any]]:
    """Classify actionable error signatures inside systemd journal lines."""
    findings: list[dict[str, Any]] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        for code, pattern, summary in JOURNAL_PATTERNS:
            if pattern.search(line):
                entry: dict[str, Any] = {"code": code, "summary": summary, "line": line}
                if code == "PORT_IN_USE":
                    ports = []
                    for m in PORT_NUM_RE.finditer(line):
                        val = int(m.group(1))
                        if 1 <= val <= 65535 and val not in ports:
                            ports.append(val)
                    entry["ports"] = ports
                findings.append(entry)
                break
    return findings


def get_unit_journal(unit: str, lines: int = 80, user_scope: bool = False) -> dict[str, Any]:
    """Fetch and classify recent journal entries for a systemd unit."""
    journalctl_bin = find_bin("journalctl")
    if not journalctl_bin:
        return {"source": "none", "lines": [], "findings": [], "note": "journalctl binary not found"}

    cmd = [journalctl_bin]
    if user_scope:
        cmd.append("--user")
    cmd.extend(["-u", unit, "-n", str(lines), "--no-pager"])

    rc, out, err = run_cmd(cmd, timeout=6.0)
    raw_lines = out.splitlines() if out.strip() else []
    note: str | None = None
    if rc != 0 and not raw_lines:
        note = err.strip() or f"journalctl exited with code {rc}"
    elif not raw_lines or (len(raw_lines) == 1 and "no entries" in raw_lines[0].lower()):
        note = "No journal entries found for this unit (may require adm/systemd-journal group)."
        raw_lines = []

    return {
        "source": "journalctl --user" if user_scope else "journalctl",
        "lines": raw_lines,
        "findings": classify_journal_lines(raw_lines),
        "note": note,
    }


def get_recent_oom_events(lines: int = 200) -> list[str]:
    """Scan recent kernel journal messages for OOM killer activity."""
    journalctl_bin = find_bin("journalctl")
    if not journalctl_bin:
        return []
    rc, out, _ = run_cmd([journalctl_bin, "-k", "-n", str(lines), "--no-pager"], timeout=5.0)
    if rc != 0 and not out.strip():
        return []
    hits = []
    for line in out.splitlines():
        lower = line.lower()
        if "oom-kill" in lower or "out of memory:" in lower or "killed process " in lower:
            hits.append(line.strip())
    return hits[-10:]


def _split_addr_port(endpoint: str) -> tuple[str, int | None]:
    if endpoint.startswith("["):
        end_bracket = endpoint.find("]")
        if end_bracket != -1 and end_bracket + 2 <= len(endpoint) and endpoint[end_bracket + 1] == ":":
            addr = endpoint[1:end_bracket]
            port_s = endpoint[end_bracket + 2 :]
            return addr, int(port_s) if port_s.isdigit() else None
    if ":" in endpoint:
        addr, port_s = endpoint.rsplit(":", 1)
        return addr, int(port_s) if port_s.isdigit() else None
    return endpoint, None


def parse_ss_listening(output: str) -> list[dict[str, Any]]:
    """Parse `ss -tulpnH` output into listening socket records."""
    records: list[dict[str, Any]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        local_ep = parts[4]
        addr, port = _split_addr_port(local_ep)
        if port is None:
            continue
        rest = " ".join(parts[6:]) if len(parts) > 6 else ""
        m = SS_PID_RE.search(rest)
        proc_name = m.group(1) if m else ""
        pid = int(m.group(2)) if m else None
        records.append(
            {
                "proto": proto,
                "local_addr": addr,
                "port": port,
                "process": proc_name,
                "pid": pid,
            }
        )
    return records


def _unit_stem(unit: str) -> str:
    base = unit.split("@", 1)[0]
    if base.endswith(".service"):
        base = base[: -len(".service")]
    return base.lower()


def check_port_conflicts(
    unit: str,
    main_pid: int | None,
    journal_findings: list[dict[str, Any]],
    listeners: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Check whether expected or journal-reported ports are occupied by another PID."""
    stem = _unit_stem(unit)
    target_ports: list[int] = list(KNOWN_SERVICE_PORTS.get(stem, ()))
    for jf in journal_findings:
        if jf.get("code") == "PORT_IN_USE":
            for p in jf.get("ports") or []:
                if p not in target_ports:
                    target_ports.append(p)

    if not target_ports:
        return {"checked_ports": [], "conflicts": [], "listeners": []}

    if listeners is None:
        ss_bin = find_bin("ss")
        if not ss_bin:
            return {"checked_ports": target_ports, "conflicts": [], "listeners": [], "note": "ss not found"}
        _, out, _ = run_cmd([ss_bin, "-tulpnH"], timeout=4.0)
        listeners = parse_ss_listening(out)

    relevant = [item for item in listeners if item["port"] in target_ports]
    conflicts: list[dict[str, Any]] = []
    for item in relevant:
        pid = item.get("pid")
        # Conflict if another PID owns the port, or if the port is held while this service is down.
        if (main_pid and pid is not None and pid != main_pid) or (not main_pid):
            conflicts.append(item)

    return {
        "checked_ports": target_ports,
        "listeners": relevant,
        "conflicts": conflicts,
    }


def check_unit_paths(unit_details: dict[str, Any]) -> dict[str, Any]:
    """Validate ExecStart binary and WorkingDirectory existence and executability."""
    binary = extract_exec_binary(unit_details.get("exec_start", ""))
    workdir = unit_details.get("working_directory", "").strip()
    issues: list[dict[str, Any]] = []

    binary_info: dict[str, Any] | None = None
    if binary:
        exists = os.path.exists(binary)
        is_exec = os.access(binary, os.X_OK) if exists else False
        binary_info = {"path": binary, "exists": exists, "executable": is_exec}
        if not exists:
            issues.append({"kind": "missing_binary", "path": binary, "detail": "ExecStart binary does not exist"})
        elif not is_exec:
            issues.append({"kind": "not_executable", "path": binary, "detail": "ExecStart binary is not executable"})

    workdir_info: dict[str, Any] | None = None
    if workdir and not workdir.startswith(("-", "!")):
        wd_exists = os.path.isdir(workdir)
        workdir_info = {"path": workdir, "exists": wd_exists}
        if not wd_exists:
            issues.append({"kind": "missing_workdir", "path": workdir, "detail": "WorkingDirectory does not exist"})

    namei_output = ""
    if issues:
        namei_bin = find_bin("namei")
        if namei_bin:
            rc, out, _ = run_cmd([namei_bin, "-l", issues[0]["path"]], timeout=3.0)
            if rc == 0 or out.strip():
                namei_output = out.strip()

    return {
        "binary": binary_info,
        "working_directory": workdir_info,
        "issues": issues,
        "namei": namei_output,
    }


def run_systemd_verify(fragment_path: str | None) -> dict[str, Any]:
    """Run `systemd-analyze verify` on a unit file if present."""
    if not fragment_path or not os.path.isfile(fragment_path):
        return {"status": "skipped", "output": "", "reason": "no local unit file path"}
    sa_bin = find_bin("systemd-analyze")
    if not sa_bin:
        return {"status": "skipped", "output": "", "reason": "systemd-analyze not found"}
    rc, out, err = run_cmd([sa_bin, "verify", fragment_path], timeout=5.0)
    combined = f"{out}\n{err}".strip()
    if rc == 0 and not combined:
        return {"status": "ok", "output": "", "reason": None}
    if rc == 0:
        return {"status": "warn", "output": combined, "reason": None}
    return {"status": "fail", "output": combined, "reason": f"exit code {rc}"}


def run_config_validator(unit: str) -> dict[str, Any]:
    """Run daemon-native configuration syntax validation when supported and installed."""
    stem = _unit_stem(unit)
    spec = CONFIG_VALIDATORS.get(stem)
    if not spec:
        return {"status": "skipped", "command": None, "output": "", "reason": "no built-in config validator"}

    bin_path = find_bin(spec[0])
    if not bin_path:
        return {
            "status": "skipped",
            "command": " ".join(spec),
            "output": "",
            "reason": f"{spec[0]} binary not found",
        }

    rc, out, err = run_cmd([bin_path, *spec[1:]], timeout=6.0)
    combined = f"{out}\n{err}".strip()
    lower = combined.lower()

    if rc == 0:
        return {"status": "ok", "command": " ".join(spec), "output": combined[-500:], "reason": None}

    if any(marker in lower for marker in PERMISSION_DENIED_MARKERS):
        return {
            "status": "skipped",
            "command": " ".join(spec),
            "output": combined[-400:],
            "reason": "requires root privileges (run with sudo)",
        }

    if not combined and os.geteuid() != 0:
        return {
            "status": "skipped",
            "command": " ".join(spec),
            "output": "",
            "reason": f"exit code {rc} with no output (may require root privileges — run with sudo)",
        }

    return {
        "status": "fail",
        "command": " ".join(spec),
        "output": combined[-600:],
        "reason": f"config test exited with code {rc}",
    }
