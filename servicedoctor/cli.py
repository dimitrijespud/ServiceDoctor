"""Command-line interface for ServiceDoctor (sdr)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .boot import get_boot_analysis
from .diagnose import Diagnosis, diagnose_boot, diagnose_overview, diagnose_unit
from .forensics import (
    check_port_conflicts,
    check_unit_paths,
    get_recent_oom_events,
    get_unit_journal,
    run_config_validator,
    run_systemd_verify,
)
from .units import get_system_overview, get_timers, get_unit_details
from .utils import (
    ANSI_BOLD,
    ANSI_CYAN,
    ANSI_DIM,
    badge,
    colorize,
    format_bytes,
    format_duration,
    use_color_for,
)
from .watch import watch_services

SUBCOMMANDS = frozenset({"check", "diagnose", "boot", "watch", "timers", "-h", "--help", "-V", "--version"})


def _normalize_argv(argv: list[str]) -> list[str]:
    if not argv or argv[0] not in SUBCOMMANDS:
        return ["check", *argv]
    return list(argv)


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _section(title: str, use_color: bool) -> None:
    print()
    print(colorize(f"=== {title} ===", ANSI_CYAN, use_color))


def _print_diagnoses(diagnoses: list[Diagnosis], use_color: bool) -> None:
    _section("Diagnosis & Recommended Actions", use_color)
    for d in diagnoses:
        sev_label = "OK" if d.severity == "ok" else ("FAIL" if d.severity == "critical" else d.severity.upper())
        print(f"  {badge(sev_label, use_color)} {colorize(d.title, ANSI_BOLD, use_color)} ({d.code})")
        print(f"       {d.explanation}")
        for action in d.actions:
            print(f"       -> {action}")


def _exit_code_for_diagnoses(diagnoses: list[Diagnosis]) -> int:
    return 1 if any(d.severity == "critical" for d in diagnoses) else 0


def cmd_check(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    overview = get_system_overview(user_scope=args.user, restarts_min=args.restarts_min)
    oom_events = [] if args.user else get_recent_oom_events(lines=200)
    diagnoses = diagnose_overview(overview, oom_events)

    if args.json:
        _print_json(
            {
                "overview": {k: v for k, v in overview.items() if k != "services"},
                "oom_events": oom_events,
                "diagnoses": [d.to_dict() for d in diagnoses],
            }
        )
        return _exit_code_for_diagnoses(diagnoses)

    scope_label = "user" if args.user else "system"
    print(colorize(f"ServiceDoctor Overview ({scope_label} scope)", ANSI_BOLD, use_color))

    _section("systemd State", use_color)
    st = overview["system_state"]
    sb = badge("OK" if st == "running" else ("WARN" if st == "degraded" else "INFO"), use_color)
    print(f"  {sb} State: {st}  |  Monitored active/failed services: {overview['total_services']}")
    if overview.get("error"):
        print(f"  {badge('FAIL', use_color)} {overview['error']}")

    _section(f"Failed Units ({len(overview['failed_units'])})", use_color)
    if not overview["failed_units"]:
        print(f"  {badge('OK', use_color)} No failed units.")
    else:
        for u in overview["failed_units"]:
            print(f"  {badge('FAIL', use_color)} {u['unit']:<34} {u['active']}/{u['sub']}  {u['description']}")

    _section(f"Restarted / Flapping Services ({len(overview['flapping_services'])})", use_color)
    if not overview["flapping_services"]:
        print(f"  {badge('OK', use_color)} No services with NRestarts >= {args.restarts_min} or auto-restart.")
    else:
        for s in overview["flapping_services"]:
            lvl = "FAIL" if s["sub_state"] == "auto-restart" or s["n_restarts"] >= 3 else "WARN"
            print(f"  {badge(lvl, use_color)} {s['id']:<34} {s['active_state']}/{s['sub_state']}  NRestarts={s['n_restarts']}")

    if oom_events:
        _section(f"Recent Kernel OOM Events ({len(oom_events)})", use_color)
        for line in oom_events[-5:]:
            print(f"  {badge('WARN', use_color)} {line}")

    _print_diagnoses(diagnoses, use_color)
    return _exit_code_for_diagnoses(diagnoses)


def cmd_diagnose(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    details = get_unit_details(args.unit, user_scope=args.user)
    unit = details["id"]

    journal = get_unit_journal(unit, lines=args.lines, user_scope=args.user)
    port_check = check_port_conflicts(unit, details.get("main_pid") or 0, journal["findings"])
    path_check = check_unit_paths(details)
    verify = run_systemd_verify(details.get("fragment_path"))
    config_check = (
        {"status": "skipped", "command": None, "output": "", "reason": "skipped (--no-config)"}
        if args.no_config
        else run_config_validator(unit)
    )

    diagnoses = diagnose_unit(details, journal, port_check, path_check, verify, config_check)

    payload = {
        "unit": unit,
        "details": {k: v for k, v in details.items() if k != "raw"},
        "journal": {k: v for k, v in journal.items() if k != "lines"},
        "port_check": port_check,
        "path_check": path_check,
        "verify": verify,
        "config_check": config_check,
        "diagnoses": [d.to_dict() for d in diagnoses],
    }

    if args.json:
        _print_json(payload)
        return _exit_code_for_diagnoses(diagnoses)

    print(colorize(f"ServiceDoctor Unit Diagnosis: {unit}", ANSI_BOLD, use_color))

    _section("Unit Status", use_color)
    act = details.get("active_state", "")
    sub = details.get("sub_state", "")
    ub = badge("OK" if act == "active" else ("FAIL" if act == "failed" or details.get("load_state") == "not-found" else "WARN"), use_color)
    print(f"  {ub} {unit}  load={details.get('load_state')}  active={act}/{sub}  enabled={details.get('unit_file_state') or '-'}")
    if details.get("description"):
        print(f"       Desc     : {details['description']}")
    print(
        f"       Result   : {details.get('result') or '-'}  |  Exit={details.get('exec_main_status')}  "
        f"|  NRestarts={details.get('n_restarts', 0)}  |  MainPID={details.get('main_pid', 0)}"
    )
    if details.get("memory_current") is not None:
        print(f"       Memory   : {format_bytes(details['memory_current'])}")
    if details.get("fragment_path"):
        print(f"       Unit file: {details['fragment_path']}")

    _section("Checks (Paths, Ports, Config, Verify)", use_color)
    bin_info = path_check.get("binary")
    if bin_info:
        ok = bin_info["exists"] and bin_info["executable"]
        print(f"  {badge('OK' if ok else 'FAIL', use_color)} ExecStart : {bin_info['path']} (exists={bin_info['exists']}, exec={bin_info['executable']})")
    wd_info = path_check.get("working_directory")
    if wd_info:
        print(f"  {badge('OK' if wd_info['exists'] else 'FAIL', use_color)} WorkDir   : {wd_info['path']} (exists={wd_info['exists']})")
    if path_check.get("namei"):
        for line in path_check["namei"].splitlines()[:6]:
            print(colorize(f"       {line}", ANSI_DIM, use_color))

    if port_check.get("checked_ports"):
        ports_txt = ", ".join(str(p) for p in port_check["checked_ports"])
        if port_check.get("conflicts"):
            print(f"  {badge('FAIL', use_color)} Ports     : checked [{ports_txt}] — {len(port_check['conflicts'])} conflict(s)!")
            for c in port_check["conflicts"][:5]:
                print(f"       TCP/UDP {c['port']} held by {c.get('process') or 'unknown'} (PID {c.get('pid') or '?'})")
        else:
            print(f"  {badge('OK', use_color)} Ports     : checked [{ports_txt}] — no conflicts detected")

    cfg_st = config_check.get("status", "skipped")
    cfg_badge = badge("OK" if cfg_st == "ok" else ("FAIL" if cfg_st == "fail" else "SKIP"), use_color)
    cfg_detail = config_check.get("reason") or "syntax valid"
    cfg_cmd = f"`{config_check['command']}` -> " if config_check.get("command") else ""
    print(f"  {cfg_badge} Config    : {cfg_cmd}{cfg_detail}")
    if cfg_st == "fail" and config_check.get("output"):
        print(colorize(f"       {config_check['output'].splitlines()[-1]}", ANSI_DIM, use_color))

    v_st = verify.get("status", "skipped")
    v_badge = badge("OK" if v_st == "ok" else ("FAIL" if v_st == "fail" else ("WARN" if v_st == "warn" else "SKIP")), use_color)
    print(f"  {v_badge} Verify    : {verify.get('reason') or ('passed' if v_st == 'ok' else 'warnings reported')}")

    _section(f"Journal Findings ({len(journal['findings'])})", use_color)
    if journal.get("note"):
        print(f"  {badge('INFO', use_color)} {journal['note']}")
    if not journal["findings"]:
        print(f"  {badge('OK', use_color)} No error signatures found in last {args.lines} lines.")
    else:
        for item in journal["findings"][-6:]:
            print(f"  {badge('WARN', use_color)} [{item['code']}] {item['line']}")

    _print_diagnoses(diagnoses, use_color)
    return _exit_code_for_diagnoses(diagnoses)


def cmd_boot(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    boot = get_boot_analysis(top=args.top)
    diagnoses = diagnose_boot(boot, warn_sec=args.warn_sec)

    if args.json:
        _print_json({"boot": boot, "diagnoses": [d.to_dict() for d in diagnoses]})
        return 0

    _section("Boot Time Summary", use_color)
    s = boot["summary"]
    if boot.get("error"):
        print(f"  {badge('FAIL', use_color)} {boot['error']}")
        return 1
    parts = [
        f"{label}={format_duration(s.get(f'{key}_s'))}"
        for label, key in (
            ("firmware", "firmware"),
            ("loader", "loader"),
            ("kernel", "kernel"),
            ("initrd", "initrd"),
            ("userspace", "userspace"),
            ("total", "total"),
        )
        if s.get(f"{key}_s") is not None
    ]
    print(f"  {badge('INFO', use_color)} " + " | ".join(parts))
    if s.get("target_reached_line"):
        print(f"       {s['target_reached_line']}")

    _section(f"Slowest Units (blame, top {args.top})", use_color)
    for item in boot["blame"]:
        bg_tag = " [bg/timer]" if item["is_background_job"] else ""
        lvl = "INFO" if item["is_background_job"] else ("WARN" if item["duration_s"] >= args.warn_sec else "OK")
        print(f"  {badge(lvl, use_color)} {item['duration_raw']:>12}  {item['unit']}{bg_tag}")

    if boot["critical_chain"]:
        _section("Critical Chain (actual boot blockers)", use_color)
        for node in boot["critical_chain"][:12]:
            print(f"  {node['raw']}")

    _print_diagnoses(diagnoses, use_color)
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    watch_services(
        interval=args.interval,
        count=args.count,
        user_scope=args.user,
        use_color=use_color,
        as_json=args.json,
    )
    return 0


def cmd_timers(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    res = get_timers(user_scope=args.user, include_all=True)

    if args.json:
        _print_json(res)
        return 0 if not res.get("error") else 1

    scope_label = "user" if args.user else "system"
    _section(f"systemd Timers ({scope_label} scope: {len(res['timers'])})", use_color)
    if res.get("error"):
        print(f"  {badge('FAIL', use_color)} {res['error']}")
        return 1
    if not res["timers"]:
        print("  No timers found.")
        return 0

    for t in res["timers"]:
        lvl = "FAIL" if t["activates_failed"] else "OK"
        fail_tag = " [TARGET FAILED]" if t["activates_failed"] else ""
        print(f"  {badge(lvl, use_color)} {t['timer']:<36} -> {t['activates']:<34}{fail_tag}")
    return 1 if any(t["activates_failed"] for t in res["timers"]) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sdr",
        description=(
            "Zero-dependency Linux diagnostic CLI for failed/flapping systemd services, "
            "port conflicts, config validation, OOM/journal forensics, and boot analysis."
        ),
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check system state, failed units, flapping services, and OOM events (default)")
    p_check.add_argument("--user", action="store_true", help="Inspect systemd --user scope instead of system scope")
    p_check.add_argument("--restarts-min", type=int, default=1, help="Flag services with NRestarts >= N (default: 1)")
    p_check.add_argument("--json", action="store_true", help="Output JSON")
    p_check.set_defaults(func=cmd_check)

    p_diag = sub.add_parser("diagnose", help="Run deep root-cause diagnostics on a specific systemd unit")
    p_diag.add_argument("unit", help="Unit name (e.g. nginx, cups, sshd, or full name.service)")
    p_diag.add_argument("--user", action="store_true", help="Query systemd --user scope")
    p_diag.add_argument("--lines", type=int, default=80, help="Trailing journal lines to inspect (default: 80)")
    p_diag.add_argument("--no-config", action="store_true", help="Skip daemon-native config validator")
    p_diag.add_argument("--json", action="store_true", help="Output JSON")
    p_diag.set_defaults(func=cmd_diagnose)

    p_boot = sub.add_parser("boot", help="Analyze boot time, blame list, and critical chain")
    p_boot.add_argument("--top", type=int, default=15, help="Max blame entries to display (default: 15)")
    p_boot.add_argument("--warn-sec", type=float, default=5.0, help="Bottleneck warning threshold in seconds (default: 5)")
    p_boot.add_argument("--json", action="store_true", help="Output JSON")
    p_boot.set_defaults(func=cmd_boot)

    p_watch = sub.add_parser("watch", help="Watch systemd services live for failures, restarts, and flapping")
    p_watch.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds (default: 2.0)")
    p_watch.add_argument("--count", type=int, default=None, help="Stop after N polls (useful for testing)")
    p_watch.add_argument("--user", action="store_true", help="Watch systemd --user scope")
    p_watch.add_argument("--json", action="store_true", help="Stream events as JSON Lines")
    p_watch.set_defaults(func=cmd_watch)

    p_timers = sub.add_parser("timers", help="List systemd timers and flag any targeting a failed unit")
    p_timers.add_argument("--user", action="store_true", help="Inspect systemd --user timers")
    p_timers.add_argument("--json", action="store_true", help="Output JSON")
    p_timers.set_defaults(func=cmd_timers)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    normalized = _normalize_argv(raw)
    parser = build_parser()
    args = parser.parse_args(normalized)
    return int(args.func(args))
