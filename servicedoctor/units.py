"""systemd unit inspection, failed/flapping detection, and timer status."""

from __future__ import annotations

import re
from typing import Any

from .utils import find_bin, normalize_unit_name, run_cmd

EXEC_PATH_RE = re.compile(r"\bpath=([^;\s]+)")
UNIT_TIMER_SUFFIXES = (".timer",)

SHOW_BATCH_PROPS = "Id,ActiveState,SubState,NRestarts,Result"
SHOW_DETAIL_PROPS = (
    "Id,Description,LoadState,ActiveState,SubState,UnitFileState,Result,"
    "ExecMainStatus,ExecMainCode,NRestarts,MainPID,MemoryCurrent,"
    "FragmentPath,ExecStart,User,WorkingDirectory,ConditionResult,"
    "AssertResult,StateChangeTimestamp"
)


def parse_failed_units(output: str) -> list[dict[str, str]]:
    """Parse `systemctl --failed --no-pager --no-legend --plain` output."""
    units: list[dict[str, str]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 4)
        if len(parts) < 4:
            continue
        unit, load, active, sub = parts[:4]
        desc = parts[4].strip() if len(parts) >= 5 else ""
        units.append(
            {
                "unit": unit,
                "load": load,
                "active": active,
                "sub": sub,
                "description": desc,
            }
        )
    return units


def _parse_optional_int(val: str | None) -> int | None:
    if val is None:
        return None
    s = val.strip()
    if not s or s in {"[not set]", "infinity", "n/a"}:
        return None
    try:
        parsed = int(s)
    except ValueError:
        return None
    # systemd uses UINT64_MAX when MemoryCurrent is unset on older versions.
    if parsed >= (1 << 63):
        return None
    return parsed


def parse_unit_properties(output: str) -> dict[str, Any]:
    """Parse `systemctl show` Key=Value output into a normalized dictionary."""
    raw: dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        raw[key.strip()] = value.strip()

    if not raw:
        return {}

    return {
        "id": raw.get("Id", ""),
        "description": raw.get("Description", ""),
        "load_state": raw.get("LoadState", ""),
        "active_state": raw.get("ActiveState", ""),
        "sub_state": raw.get("SubState", ""),
        "unit_file_state": raw.get("UnitFileState", ""),
        "result": raw.get("Result", ""),
        "exec_main_status": _parse_optional_int(raw.get("ExecMainStatus")),
        "exec_main_code": _parse_optional_int(raw.get("ExecMainCode")),
        "n_restarts": _parse_optional_int(raw.get("NRestarts")) or 0,
        "main_pid": _parse_optional_int(raw.get("MainPID")) or 0,
        "memory_current": _parse_optional_int(raw.get("MemoryCurrent")),
        "fragment_path": raw.get("FragmentPath", ""),
        "exec_start": raw.get("ExecStart", ""),
        "user": raw.get("User", ""),
        "working_directory": raw.get("WorkingDirectory", ""),
        "condition_result": raw.get("ConditionResult", ""),
        "assert_result": raw.get("AssertResult", ""),
        "state_change_timestamp": raw.get("StateChangeTimestamp", ""),
        "raw": raw,
    }


def extract_exec_binary(exec_start_prop: str) -> str | None:
    """Extract the executable path from systemd's ExecStart property value."""
    text = (exec_start_prop or "").strip()
    if not text:
        return None

    match = EXEC_PATH_RE.search(text)
    if match:
        return match.group(1).lstrip("-@+!:")

    # Plain fallback (e.g., unit file ExecStart line)
    first_token = text.split(None, 1)[0].strip().strip('"').strip("'")
    first_token = first_token.lstrip("-@+!:")
    return first_token or None


def _systemctl_base(user_scope: bool) -> list[str] | None:
    bin_path = find_bin("systemctl")
    if not bin_path:
        return None
    return [bin_path, "--user"] if user_scope else [bin_path]


def _batch_show_units(base: list[str], units: list[str]) -> list[dict[str, Any]]:
    if not units:
        return []
    results: list[dict[str, Any]] = []
    # Chunk unit arguments so command lines stay comfortably short.
    chunk_size = 150
    for i in range(0, len(units), chunk_size):
        chunk = units[i : i + chunk_size]
        rc, out, _ = run_cmd([*base, "show", f"--property={SHOW_BATCH_PROPS}", *chunk], timeout=8.0)
        if rc != 0 and not out.strip():
            continue
        for block in out.strip().split("\n\n"):
            parsed = parse_unit_properties(block)
            if parsed.get("id"):
                results.append(parsed)
    return results


def get_system_overview(user_scope: bool = False, restarts_min: int = 1) -> dict[str, Any]:
    """Collect overall systemd state, failed units, and flapping/restarted services."""
    base = _systemctl_base(user_scope)
    if base is None:
        return {
            "available": False,
            "scope": "user" if user_scope else "system",
            "system_state": "unknown",
            "failed_units": [],
            "flapping_services": [],
            "services": {},
            "total_services": 0,
            "error": "systemctl binary not found",
        }

    _, state_out, _ = run_cmd([*base, "is-system-running"], timeout=3.0)
    system_state = state_out.strip().splitlines()[0].strip() if state_out.strip() else "unknown"

    _, failed_out, _ = run_cmd(
        [*base, "--failed", "--no-pager", "--no-legend", "--plain"],
        timeout=5.0,
    )
    failed_units = parse_failed_units(failed_out)

    _, list_out, _ = run_cmd(
        [*base, "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"],
        timeout=6.0,
    )
    service_names: list[str] = []
    for line in list_out.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 4)
        if len(parts) >= 4 and parts[0].endswith(".service"):
            # Inspect active, activating, reloading, deactivating, or failed services.
            if parts[2] in {"active", "activating", "reloading", "deactivating", "failed"}:
                service_names.append(parts[0])

    # Include any failed services even if missed above.
    for fu in failed_units:
        if fu["unit"].endswith(".service") and fu["unit"] not in service_names:
            service_names.append(fu["unit"])

    batch_info = _batch_show_units(base, sorted(set(service_names)))
    services_map: dict[str, dict[str, Any]] = {}
    flapping: list[dict[str, Any]] = []

    for info in batch_info:
        uid = info["id"]
        entry = {
            "id": uid,
            "active_state": info["active_state"],
            "sub_state": info["sub_state"],
            "n_restarts": info["n_restarts"],
            "result": info["result"],
        }
        services_map[uid] = entry
        if info["sub_state"] == "auto-restart" or info["n_restarts"] >= max(1, restarts_min):
            flapping.append(entry)

    flapping.sort(key=lambda item: (item["sub_state"] != "auto-restart", -item["n_restarts"], item["id"]))
    return {
        "available": True,
        "scope": "user" if user_scope else "system",
        "system_state": system_state,
        "failed_units": failed_units,
        "flapping_services": flapping,
        "services": services_map,
        "total_services": len(services_map),
        "error": None,
    }


def get_unit_details(unit: str, user_scope: bool = False) -> dict[str, Any]:
    """Query detailed systemd properties for a single unit."""
    norm = normalize_unit_name(unit)
    base = _systemctl_base(user_scope)
    if base is None:
        return {"id": norm, "load_state": "error", "error": "systemctl binary not found"}

    rc, out, err = run_cmd([*base, "show", f"--property={SHOW_DETAIL_PROPS}", norm], timeout=5.0)
    parsed = parse_unit_properties(out)
    if not parsed:
        return {
            "id": norm,
            "load_state": "not-found",
            "error": err.strip() or f"systemctl show exited with code {rc}",
        }
    parsed["error"] = None
    return parsed


def parse_timers_output(output: str, failed_set: set[str] | None = None) -> list[dict[str, Any]]:
    """Parse `systemctl list-timers --all --no-pager --no-legend` output."""
    failed = failed_set or set()
    timers: list[dict[str, Any]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        tokens = stripped.split()
        timer_idx = next(
            (idx for idx, tok in enumerate(tokens) if tok.endswith(UNIT_TIMER_SUFFIXES)),
            None,
        )
        if timer_idx is None:
            continue
        timer_unit = tokens[timer_idx]
        activates = tokens[timer_idx + 1] if timer_idx + 1 < len(tokens) else ""
        # Extract the compact left-hand summary preceding the timer name.
        schedule_text = " ".join(tokens[:timer_idx]).strip()
        timers.append(
            {
                "timer": timer_unit,
                "activates": activates,
                "schedule": schedule_text,
                "activates_failed": activates in failed,
            }
        )
    return timers


def get_timers(user_scope: bool = False, include_all: bool = True) -> dict[str, Any]:
    """List systemd timers and highlight any whose target service is failed."""
    base = _systemctl_base(user_scope)
    if base is None:
        return {"timers": [], "error": "systemctl binary not found"}

    _, failed_out, _ = run_cmd(
        [*base, "--failed", "--no-pager", "--no-legend", "--plain"],
        timeout=4.0,
    )
    failed_set = {u["unit"] for u in parse_failed_units(failed_out)}

    cmd = [*base, "list-timers", "--no-pager", "--no-legend"]
    if include_all:
        cmd.append("--all")
    rc, out, err = run_cmd(cmd, timeout=5.0)
    if rc != 0 and not out.strip():
        return {"timers": [], "error": err.strip() or f"systemctl list-timers exited {rc}"}

    return {"timers": parse_timers_output(out, failed_set=failed_set), "error": None}
