"""Unit tests for journal classification, ss parsing, port conflicts, path checks, and validators."""

from __future__ import annotations

import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from servicedoctor import forensics


class TestForensics(unittest.TestCase):
    def test_classify_journal_lines_all_patterns(self) -> None:
        lines = [
            "nginx[101]: bind() to 0.0.0.0:80 failed (98: Address already in use)",
            "systemd[1]: app.service: Failed with result 'oom-kill'.",
            "app[202]: open /etc/app/secret.key: Permission denied",
            "systemd[1]: app.service: Failed at step EXEC: No such file or directory",
            "nginx[303]: nginx: configuration file /etc/nginx/nginx.conf test failed",
            "systemd[1]: app.service: Start request repeated too quickly.",
            "systemd[1]: app.service: Start operation timed out. Terminating.",
            "systemd[1]: Dependency failed for app.service.",
        ]
        findings = forensics.classify_journal_lines(lines)
        codes = [f["code"] for f in findings]
        self.assertEqual(
            codes,
            [
                "PORT_IN_USE",
                "OOM_KILLED",
                "PERMISSION_DENIED",
                "FILE_NOT_FOUND",
                "CONFIG_ERROR",
                "START_LIMIT_HIT",
                "TIMEOUT",
                "DEPENDENCY_FAILED",
            ],
        )
        self.assertEqual(findings[0]["ports"], [80])

    def test_parse_ss_listening_ipv4_ipv6_and_no_pid(self) -> None:
        raw = (
            'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1234,fd=6))\n'
            'tcp LISTEN 0 128 [::]:631 [::]:* users:(("cupsd",pid=555,fd=4))\n'
            "udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:*\n"
        )
        items = forensics.parse_ss_listening(raw)
        self.assertEqual(len(items), 3)
        self.assertEqual(items[0], {"proto": "tcp", "local_addr": "0.0.0.0", "port": 80, "process": "nginx", "pid": 1234})
        self.assertEqual(items[1]["port"], 631)
        self.assertEqual(items[1]["pid"], 555)
        self.assertEqual(items[2]["port"], 53)
        self.assertIsNone(items[2]["pid"])

    def test_check_port_conflicts(self) -> None:
        listeners = [{"proto": "tcp", "local_addr": "0.0.0.0", "port": 80, "process": "apache2", "pid": 999}]
        res = forensics.check_port_conflicts("nginx.service", main_pid=0, journal_findings=[], listeners=listeners)
        self.assertEqual(len(res["conflicts"]), 1)
        self.assertEqual(res["conflicts"][0]["process"], "apache2")

        ok = forensics.check_port_conflicts("nginx.service", main_pid=999, journal_findings=[], listeners=listeners)
        self.assertEqual(ok["conflicts"], [])

    def test_check_unit_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdr_path_") as tmpdir:
            exec_file = pathlib.Path(tmpdir) / "run.sh"
            exec_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(exec_file, stat.S_IRWXU)

            ok = forensics.check_unit_paths(
                {"exec_start": f"{{ path={exec_file} ; }}", "working_directory": tmpdir}
            )
            self.assertEqual(ok["issues"], [])

            # Non-executable binary
            os.chmod(exec_file, stat.S_IRUSR | stat.S_IWUSR)
            not_exec = forensics.check_unit_paths(
                {"exec_start": f"{{ path={exec_file} ; }}", "working_directory": ""}
            )
            self.assertEqual(not_exec["issues"][0]["kind"], "not_executable")

            # Missing binary & workdir
            missing = forensics.check_unit_paths(
                {
                    "exec_start": f"{{ path={tmpdir}/nope ; }}",
                    "working_directory": f"{tmpdir}/missing_dir",
                }
            )
            kinds = {i["kind"] for i in missing["issues"]}
            self.assertEqual(kinds, {"missing_binary", "missing_workdir"})

    def test_config_validator_permission_denied_is_skipped(self) -> None:
        with mock.patch("servicedoctor.forensics.find_bin", return_value="/usr/sbin/cupsd"):
            with mock.patch(
                "servicedoctor.forensics.run_cmd",
                return_value=(1, "", "cupsd: Unable to open /etc/cups/cupsd.conf: Permission denied"),
            ):
                res = forensics.run_config_validator("cups.service")
                self.assertEqual(res["status"], "skipped")
                self.assertIn("root", res["reason"])


if __name__ == "__main__":
    unittest.main()
