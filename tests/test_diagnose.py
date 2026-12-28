"""Unit tests for ServiceDoctor root-cause diagnosis engine."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from servicedoctor.diagnose import diagnose_boot, diagnose_overview, diagnose_unit


class TestDiagnose(unittest.TestCase):
    def test_diagnose_overview_healthy(self) -> None:
        diags = diagnose_overview(
            {"system_state": "running", "failed_units": [], "flapping_services": []},
            oom_events=[],
        )
        self.assertEqual(diags[0].code, "HEALTHY")

    def test_diagnose_overview_failed_flapping_oom(self) -> None:
        diags = diagnose_overview(
            {
                "system_state": "degraded",
                "failed_units": [{"unit": "nginx.service"}],
                "flapping_services": [{"id": "worker.service", "n_restarts": 5, "sub_state": "auto-restart"}],
            },
            oom_events=["Out of memory: Killed process 1234 (java)"],
        )
        codes = {d.code for d in diags}
        self.assertIn("FAILED_UNITS_PRESENT", codes)
        self.assertIn("FLAPPING_SERVICES_DETECTED", codes)
        self.assertIn("KERNEL_OOM_EVENTS", codes)

    def test_diagnose_unit_not_found(self) -> None:
        diags = diagnose_unit(
            {"id": "nope.service", "load_state": "not-found"},
            {"findings": []},
            {},
            {},
            {},
            {},
        )
        self.assertEqual(diags[0].code, "UNIT_NOT_FOUND")

    def test_diagnose_unit_multiple_faults(self) -> None:
        diags = diagnose_unit(
            {
                "id": "nginx.service",
                "load_state": "loaded",
                "active_state": "failed",
                "sub_state": "failed",
                "result": "oom-kill",
                "exec_main_status": 203,
                "n_restarts": 4,
            },
            {"findings": [{"code": "PORT_IN_USE"}, {"code": "START_LIMIT_HIT"}]},
            {"conflicts": [{"port": 80, "process": "apache2", "pid": 99}]},
            {"issues": [{"kind": "missing_binary", "path": "/usr/sbin/nginx", "detail": "missing"}]},
            {"status": "fail"},
            {"status": "fail", "command": "nginx -t"},
        )
        codes = {d.code for d in diags}
        self.assertIn("PORT_CONFLICT", codes)
        self.assertIn("OOM_KILLED", codes)
        self.assertIn("CONFIG_SYNTAX_ERROR", codes)
        self.assertIn("MISSING_BINARY_OR_PATH", codes)
        self.assertIn("START_LIMIT_HIT", codes)
        self.assertIn("UNIT_VERIFY_ERROR", codes)
        self.assertIn("FLAPPING_SERVICE", codes)

    def test_diagnose_boot_bottlenecks(self) -> None:
        diags = diagnose_boot(
            {
                "summary": {"total_s": 25.0},
                "blame": [{"unit": "NetworkManager-wait-online.service", "duration_s": 6.2}],
                "critical_chain": [{"unit": "cups.service", "delta_s": 7.1}],
            },
            warn_sec=5.0,
        )
        codes = {d.code for d in diags}
        self.assertIn("BOOT_SLOW_WAIT_ONLINE", codes)
        self.assertIn("BOOT_SLOW_CRITICAL_UNIT", codes)


if __name__ == "__main__":
    unittest.main()
