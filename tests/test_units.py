"""Unit tests for systemd unit parsing and duration helpers."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from servicedoctor.units import (
    extract_exec_binary,
    parse_failed_units,
    parse_timers_output,
    parse_unit_properties,
)
from servicedoctor.utils import normalize_unit_name, parse_systemd_duration


class TestUnitHelpers(unittest.TestCase):
    def test_parse_systemd_duration(self) -> None:
        self.assertAlmostEqual(parse_systemd_duration("42.458s") or 0, 42.458)
        self.assertAlmostEqual(parse_systemd_duration("720ms") or 0, 0.72)
        self.assertAlmostEqual(parse_systemd_duration("1min 12.5s") or 0, 72.5)
        self.assertAlmostEqual(parse_systemd_duration("2h 3min 4s") or 0, 7384.0)
        self.assertIsNone(parse_systemd_duration("n/a"))

    def test_normalize_unit_name(self) -> None:
        self.assertEqual(normalize_unit_name("nginx"), "nginx.service")
        self.assertEqual(normalize_unit_name("cups.service"), "cups.service")
        self.assertEqual(normalize_unit_name("apt-daily.timer"), "apt-daily.timer")
        self.assertEqual(normalize_unit_name("ssh.socket"), "ssh.socket")

    def test_parse_failed_units(self) -> None:
        raw = (
            "nginx.service   loaded failed failed A high performance web server\n"
            "backup.service  loaded failed failed Nightly backup job\n"
        )
        units = parse_failed_units(raw)
        self.assertEqual(len(units), 2)
        self.assertEqual(units[0]["unit"], "nginx.service")
        self.assertEqual(units[0]["active"], "failed")
        self.assertEqual(units[0]["description"], "A high performance web server")

    def test_parse_unit_properties(self) -> None:
        raw = (
            "Id=nginx.service\n"
            "LoadState=loaded\n"
            "ActiveState=failed\n"
            "SubState=failed\n"
            "Result=exit-code\n"
            "ExecMainStatus=1\n"
            "NRestarts=4\n"
            "MainPID=0\n"
            "MemoryCurrent=[not set]\n"
            "ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon off; }\n"
        )
        props = parse_unit_properties(raw)
        self.assertEqual(props["id"], "nginx.service")
        self.assertEqual(props["n_restarts"], 4)
        self.assertEqual(props["exec_main_status"], 1)
        self.assertIsNone(props["memory_current"])

    def test_extract_exec_binary(self) -> None:
        self.assertEqual(
            extract_exec_binary("{ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon off; }"),
            "/usr/sbin/nginx",
        )
        self.assertEqual(extract_exec_binary("-/usr/local/bin/worker --serve"), "/usr/local/bin/worker")
        self.assertEqual(extract_exec_binary("@/usr/bin/app arg1"), "/usr/bin/app")
        self.assertIsNone(extract_exec_binary(""))

    def test_parse_timers_output(self) -> None:
        raw = (
            "Mon 2026-12-28 18:00:00 CET 3h left  n/a  n/a  apt-daily.timer apt-daily.service\n"
            "n/a                         n/a      n/a  n/a  backup.timer    backup.service\n"
        )
        timers = parse_timers_output(raw, failed_set={"backup.service"})
        self.assertEqual(len(timers), 2)
        self.assertEqual(timers[0]["timer"], "apt-daily.timer")
        self.assertFalse(timers[0]["activates_failed"])
        self.assertEqual(timers[1]["activates"], "backup.service")
        self.assertTrue(timers[1]["activates_failed"])


if __name__ == "__main__":
    unittest.main()
