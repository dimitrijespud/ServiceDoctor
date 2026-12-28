"""Shared utilities for ServiceDoctor."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from typing import Any

FALLBACK_BIN_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_GREEN = "\033[32m"
ANSI_YELLOW = "\033[33m"
ANSI_RED = "\033[31m"
ANSI_CYAN = "\033[1;36m"

KNOWN_UNIT_SUFFIXES = (
    ".service",
    ".socket",
    ".timer",
    ".target",
    ".mount",
    ".automount",
    ".path",
    ".slice",
    ".scope",
    ".swap",
)

DURATION_TOKEN_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(h|min|ms|us|s)\b", re.IGNORECASE)
_DURATION_FACTORS: dict[str, float] = {
    "h": 3600.0,
    "min": 60.0,
    "s": 1.0,
    "ms": 0.001,
    "us": 0.000001,
}
_SIZE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB")


def use_color_for(stream: Any = None) -> bool:
    """Return True when ANSI colors should be emitted to stream."""
    target = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(target, "isatty", lambda: False)())


def colorize(text: str, code: str, use_color: bool) -> str:
    """Wrap text in ANSI color escape sequences when enabled."""
    if not use_color or not code:
        return text
    return f"{code}{text}{ANSI_RESET}"


def badge(level: str, use_color: bool) -> str:
    """Format a compact severity badge."""
    upper = level.upper()
    color_map = {
        "OK": ANSI_GREEN,
        "PASS": ANSI_GREEN,
        "INFO": ANSI_CYAN,
        "WARN": ANSI_YELLOW,
        "WARNING": ANSI_YELLOW,
        "FAIL": ANSI_RED,
        "ERROR": ANSI_RED,
        "CRITICAL": ANSI_RED,
        "SKIP": ANSI_DIM,
    }
    return colorize(f"[{upper}]", color_map.get(upper, ""), use_color)


def find_bin(name: str) -> str | None:
    """Locate an executable, checking common sbin/bin directories if omitted from PATH."""
    found = shutil.which(name)
    if found:
        return found
    for directory in FALLBACK_BIN_DIRS:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def run_cmd(
    args: list[str],
    timeout: float = 5.0,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Safely execute a subprocess without raising on timeouts, missing binaries, or EACCES."""
    if not args or not args[0]:
        return 127, "", "binary not found"
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout:.1f}s"
    except FileNotFoundError:
        return 127, "", f"binary not found: {args[0]}"
    except PermissionError as exc:
        return 126, "", f"permission denied: {exc}"
    except OSError as exc:
        return 1, "", str(exc)


def parse_systemd_duration(text: str) -> float | None:
    """Parse systemd duration text like '1min 12.345s', '42.458s', or '720ms' into seconds."""
    matches = DURATION_TOKEN_RE.findall(text or "")
    if not matches:
        return None
    total = 0.0
    for amount_s, unit in matches:
        total += float(amount_s) * _DURATION_FACTORS[unit.lower()]
    return round(total, 6)


def format_duration(seconds: float | None) -> str:
    """Format seconds compactly as ms, s, or min/s."""
    if seconds is None:
        return "-"
    if seconds < 1.0:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60.0:
        return f"{seconds:.3f}s"
    mins = int(seconds // 60)
    rem = seconds - mins * 60
    return f"{mins}m {rem:.1f}s"


def format_bytes(num_bytes: int | None) -> str:
    """Format byte count as a human-readable binary unit string."""
    if num_bytes is None:
        return "-"
    value = float(abs(num_bytes))
    sign = "-" if num_bytes < 0 else ""
    for unit in _SIZE_UNITS:
        if value < 1024.0 or unit == _SIZE_UNITS[-1]:
            if unit == "B":
                return f"{sign}{int(round(value))} {unit}"
            return f"{sign}{value:.1f} {unit}"
        value /= 1024.0
    return f"{sign}{value:.1f} TiB"


def normalize_unit_name(name: str) -> str:
    """Append '.service' when no recognized systemd unit suffix is present."""
    clean = (name or "").strip()
    if not clean:
        return clean
    lower = clean.lower()
    if any(lower.endswith(suffix) for suffix in KNOWN_UNIT_SUFFIXES):
        return clean
    return f"{clean}.service"
