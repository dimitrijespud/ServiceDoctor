"""systemd boot-time analysis (summary, blame, critical-chain)."""

from __future__ import annotations

import re
from typing import Any

from .utils import find_bin, parse_systemd_duration, run_cmd

BOOT_PART_RE = re.compile(r"([\d.]+(?:min\s+[\d.]+)?(?:ms|us|s))\s*\((firmware|loader|kernel|initrd|userspace)\)", re.IGNORECASE)
BOOT_TOTAL_RE = re.compile(r"=\s*([\d.]+(?:min\s+[\d.]+)?(?:ms|us|s))", re.IGNORECASE)
CHAIN_AT_RE = re.compile(r"@([\d.]+(?:min\s+[\d.]+)?(?:ms|us|s))", re.IGNORECASE)
CHAIN_DELTA_RE = re.compile(r"\+([\d.]+(?:min\s+[\d.]+)?(?:ms|us|s))", re.IGNORECASE)

BACKGROUND_JOB_PREFIXES = (
    "apt-daily",
    "fstrim.service",
    "systemd-suspend",
    "systemd-hibernate",
    "logrotate.service",
    "man-db.service",
    "unattended-upgrades.service",
    "dpkg-db-backup.service",
    "fwupd-refresh.service",
)


def parse_boot_summary(output: str) -> dict[str, Any]:
    """Parse `systemd-analyze` summary output into structured stage durations."""
    result: dict[str, Any] = {
        "firmware_s": None,
        "loader_s": None,
        "kernel_s": None,
        "initrd_s": None,
        "userspace_s": None,
        "total_s": None,
        "target_reached_line": "",
        "raw": output.strip(),
    }
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("startup finished in"):
            for dur_text, stage in BOOT_PART_RE.findall(stripped):
                result[f"{stage.lower()}_s"] = parse_systemd_duration(dur_text)
            tm = BOOT_TOTAL_RE.search(stripped)
            if tm:
                result["total_s"] = parse_systemd_duration(tm.group(1))
        elif "reached after" in stripped.lower():
            result["target_reached_line"] = stripped
    return result


def parse_boot_blame(output: str, top: int = 15) -> list[dict[str, Any]]:
    """Parse `systemd-analyze blame` output, tagging post-boot maintenance units."""
    entries: list[dict[str, Any]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 2:
            continue
        unit = parts[-1]
        dur_text = " ".join(parts[:-1])
        dur_s = parse_systemd_duration(dur_text)
        if dur_s is None:
            continue
        is_bg = any(unit.startswith(p) for p in BACKGROUND_JOB_PREFIXES)
        entries.append(
            {
                "unit": unit,
                "duration_s": dur_s,
                "duration_raw": dur_text,
                "is_background_job": is_bg,
            }
        )
    if top > 0:
        return entries[:top]
    return entries


def parse_critical_chain(output: str) -> list[dict[str, Any]]:
    """Parse `systemd-analyze critical-chain` output into unit timing nodes."""
    nodes: list[dict[str, Any]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("the time "):
            continue
        # Strip tree-drawing glyphs (`└`, `─`, `│`, etc.) to extract the unit token.
        cleaned = re.sub(r"^[^\w@.\-]+", "", stripped).strip()
        if not cleaned:
            continue
        unit = cleaned.split()[0]
        at_m = CHAIN_AT_RE.search(cleaned)
        delta_m = CHAIN_DELTA_RE.search(cleaned)
        nodes.append(
            {
                "unit": unit,
                "at_s": parse_systemd_duration(at_m.group(1)) if at_m else None,
                "delta_s": parse_systemd_duration(delta_m.group(1)) if delta_m else None,
                "raw": line.rstrip(),
            }
        )
    return nodes


def get_boot_analysis(top: int = 15) -> dict[str, Any]:
    """Run systemd-analyze summary, blame, and critical-chain."""
    sa_bin = find_bin("systemd-analyze")
    if not sa_bin:
        return {
            "available": False,
            "summary": parse_boot_summary(""),
            "blame": [],
            "critical_chain": [],
            "error": "systemd-analyze binary not found",
        }

    _, sum_out, sum_err = run_cmd([sa_bin], timeout=5.0)
    _, blame_out, _ = run_cmd([sa_bin, "blame", "--no-pager"], timeout=6.0)
    _, chain_out, _ = run_cmd([sa_bin, "critical-chain", "--no-pager"], timeout=6.0)

    error = None
    if not sum_out.strip() and sum_err.strip():
        error = sum_err.strip()

    return {
        "available": True,
        "summary": parse_boot_summary(sum_out),
        "blame": parse_boot_blame(blame_out, top=top),
        "critical_chain": parse_critical_chain(chain_out),
        "error": error,
    }
