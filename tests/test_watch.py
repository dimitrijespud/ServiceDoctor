"""Unit tests for live service state diffing in watch mode."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from servicedoctor.watch import diff_service_snapshots


class TestWatch(unittest.TestCase):
    def test_diff_service_snapshots_all_transitions(self) -> None:
        prev = {
            "nginx.service": {"active_state": "active", "sub_state": "running", "n_restarts": 0, "result": "success"},
            "api.service": {"active_state": "active", "sub_state": "running", "n_restarts": 1, "result": "success"},
            "worker.service": {"active_state": "active", "sub_state": "running", "n_restarts": 0, "result": "success"},
            "db.service": {"active_state": "failed", "sub_state": "failed", "n_restarts": 2, "result": "exit-code"},
            "cron.service": {"active_state": "active", "sub_state": "running", "n_restarts": 0, "result": "success"},
        }
        curr = {
            "nginx.service": {"active_state": "failed", "sub_state": "failed", "n_restarts": 0, "result": "exit-code"},
            "api.service": {"active_state": "active", "sub_state": "running", "n_restarts": 2, "result": "success"},
            "worker.service": {"active_state": "activating", "sub_state": "auto-restart", "n_restarts": 3, "result": "exit-code"},
            "db.service": {"active_state": "active", "sub_state": "running", "n_restarts": 2, "result": "success"},
            "cron.service": {"active_state": "inactive", "sub_state": "dead", "n_restarts": 0, "result": "success"},
        }
        events = {e["unit"]: e["event"] for e in diff_service_snapshots(prev, curr)}
        self.assertEqual(events["nginx.service"], "FAILED")
        self.assertEqual(events["api.service"], "RESTARTED")
        self.assertEqual(events["worker.service"], "FLAPPING")
        self.assertEqual(events["db.service"], "RECOVERED")
        self.assertEqual(events["cron.service"], "STOPPED")


if __name__ == "__main__":
    unittest.main()
