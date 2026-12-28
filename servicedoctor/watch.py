"""Live watcher for flapping, restarting, or newly failed systemd services."""

from __future__ import annotations

import datetime as dt
import json
import signal
import time
from typing import Any

from .units import get_system_overview
from .utils import ANSI_BOLD, badge, colorize

_STOP_REQUESTED = False


def _handle_signal(_signum: int, _frame: Any) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def diff_service_snapshots(
    prev: dict[str, dict[str, Any]],
    curr: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compare two service state snapshots and emit transition events."""
    events: list[dict[str, Any]] = []
    timestamp = dt.datetime.now().strftime("%H:%M:%S")
    all_units = sorted(set(prev.keys()) | set(curr.keys()))

    for unit in all_units:
        before = prev.get(unit)
        after = curr.get(unit)
        if before is None or after is None:
            continue

        b_active = before.get("active_state", "")
        a_active = after.get("active_state", "")
        b_sub = before.get("sub_state", "")
        a_sub = after.get("sub_state", "")
        b_rest = int(before.get("n_restarts") or 0)
        a_rest = int(after.get("n_restarts") or 0)
        delta_rest = a_rest - b_rest

        if a_active == "failed" and b_active != "failed":
            events.append(
                {
                    "time": timestamp,
                    "event": "FAILED",
                    "unit": unit,
                    "detail": f"{b_active}/{b_sub} -> {a_active}/{a_sub} (result={after.get('result')})",
                }
            )
        elif a_sub == "auto-restart" and b_sub != "auto-restart":
            events.append(
                {
                    "time": timestamp,
                    "event": "FLAPPING",
                    "unit": unit,
                    "detail": f"entered auto-restart (NRestarts={a_rest})",
                }
            )
        elif delta_rest > 0:
            evt_kind = "FLAPPING" if delta_rest >= 2 else "RESTARTED"
            events.append(
                {
                    "time": timestamp,
                    "event": evt_kind,
                    "unit": unit,
                    "detail": f"NRestarts {b_rest} -> {a_rest} (+{delta_rest}), state={a_active}/{a_sub}",
                }
            )
        elif b_active in {"failed"} or b_sub == "auto-restart":
            if a_active == "active":
                events.append(
                    {
                        "time": timestamp,
                        "event": "RECOVERED",
                        "unit": unit,
                        "detail": f"{b_active}/{b_sub} -> {a_active}/{a_sub}",
                    }
                )
        elif b_active == "active" and a_active == "inactive":
            events.append(
                {
                    "time": timestamp,
                    "event": "STOPPED",
                    "unit": unit,
                    "detail": f"{b_active}/{b_sub} -> {a_active}/{a_sub}",
                }
            )

    return events


def watch_services(
    interval: float = 2.0,
    count: int | None = None,
    user_scope: bool = False,
    use_color: bool = True,
    as_json: bool = False,
) -> dict[str, Any]:
    """Poll systemd service states and report failures, restarts, and flapping live."""
    global _STOP_REQUESTED
    _STOP_REQUESTED = False

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    all_events: list[dict[str, Any]] = []
    polls = 0
    scope_label = "user" if user_scope else "system"

    try:
        baseline = get_system_overview(user_scope=user_scope, restarts_min=1)
        prev_services = baseline.get("services") or {}
        polls = 1

        if not as_json:
            print(
                f"Watching {len(prev_services)} {scope_label} service(s) every {interval:g}s. "
                "Press Ctrl+C to stop."
            )

        while not _STOP_REQUESTED:
            if count is not None and polls >= count:
                break
            time.sleep(max(0.05, interval))
            if _STOP_REQUESTED:
                break
            snap = get_system_overview(user_scope=user_scope, restarts_min=1)
            curr_services = snap.get("services") or {}
            polls += 1

            events = diff_service_snapshots(prev_services, curr_services)
            prev_services = curr_services
            for evt in events:
                all_events.append(evt)
                if as_json:
                    print(json.dumps(evt), flush=True)
                else:
                    lvl = (
                        "FAIL"
                        if evt["event"] == "FAILED"
                        else ("WARN" if evt["event"] in {"FLAPPING", "RESTARTED", "STOPPED"} else "OK")
                    )
                    print(
                        f"  [{evt['time']}] {badge(lvl, use_color)} {colorize(evt['event'], ANSI_BOLD, use_color):<10} "
                        f"{evt['unit']} — {evt['detail']}",
                        flush=True,
                    )
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

    summary = {"scope": scope_label, "polls": polls, "events": all_events}
    if not as_json:
        print()
        print(f"Watch finished after {polls} poll(s): {len(all_events)} event(s) recorded.")
    return summary
