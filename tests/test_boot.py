"""Unit tests for systemd-analyze boot parsing."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from servicedoctor.boot import parse_boot_blame, parse_boot_summary, parse_critical_chain

SAMPLE_SUMMARY = """\
Startup finished in 3.178s (firmware) + 3.803s (loader) + 720ms (kernel) + 1.478s (initrd) + 21.689s (userspace) = 30.870s
graphical.target reached after 21.688s in userspace.
"""

SAMPLE_BLAME = """\
42.458s apt-daily-upgrade.service
18.682s apt-daily.service
 5.737s NetworkManager-wait-online.service
 1.210s cups.service
"""

SAMPLE_CHAIN = """\
The time when unit became active or started is printed after the "@" character.
The time the unit took to start is printed after the "+" character.

graphical.target @21.688s
└─multi-user.target @21.688s
  └─NetworkManager-wait-online.service @4.100s +5.737s
    └─NetworkManager.service @2.800s +1.290s
"""


class TestBoot(unittest.TestCase):
    def test_parse_boot_summary(self) -> None:
        s = parse_boot_summary(SAMPLE_SUMMARY)
        self.assertAlmostEqual(s["firmware_s"], 3.178)
        self.assertAlmostEqual(s["loader_s"], 3.803)
        self.assertAlmostEqual(s["kernel_s"], 0.720)
        self.assertAlmostEqual(s["initrd_s"], 1.478)
        self.assertAlmostEqual(s["userspace_s"], 21.689)
        self.assertAlmostEqual(s["total_s"], 30.870)
        self.assertIn("graphical.target", s["target_reached_line"])

    def test_parse_boot_blame(self) -> None:
        blame = parse_boot_blame(SAMPLE_BLAME, top=10)
        self.assertEqual(len(blame), 4)
        self.assertTrue(blame[0]["is_background_job"])
        self.assertTrue(blame[1]["is_background_job"])
        self.assertFalse(blame[2]["is_background_job"])
        self.assertAlmostEqual(blame[2]["duration_s"], 5.737)

    def test_parse_critical_chain(self) -> None:
        nodes = parse_critical_chain(SAMPLE_CHAIN)
        self.assertEqual(len(nodes), 4)
        self.assertEqual(nodes[2]["unit"], "NetworkManager-wait-online.service")
        self.assertAlmostEqual(nodes[2]["at_s"], 4.1)
        self.assertAlmostEqual(nodes[2]["delta_s"], 5.737)


if __name__ == "__main__":
    unittest.main()
