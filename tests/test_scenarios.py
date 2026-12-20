"""Run the full offline scenario suite (scenarios/) as a unittest, so CI covers it too.

The scenarios drive scripts/oh2p_nand_backup.py and scripts/catch_burn_window.py against
scenarios/stub_update.py — a software stand-in for update.exe. Nothing here opens a USB
device.
"""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCEN = ROOT / "scenarios"


def run_script(name, timeout=900):
    cp = subprocess.run([sys.executable, str(SCEN / name)], cwd=str(SCEN),
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    return cp.returncode, cp.stdout


class ScenarioTests(unittest.TestCase):
    def test_backup_scenarios(self):
        rc, out = run_script("run_tests.py")
        self.assertEqual(rc, 0, out[-3000:])

    def test_no_data_partition_scenario(self):
        rc, out = run_script("test_h.py")
        self.assertEqual(rc, 0, out[-1500:])

    def test_resume_scenario(self):
        rc, out = run_script("test_k.py")
        self.assertEqual(rc, 0, out[-1500:])

    def test_window_catcher_scenario(self):
        rc, out = run_script("test_catch.py", timeout=300)
        self.assertEqual(rc, 0, out[-1500:])


if __name__ == "__main__":
    unittest.main()
