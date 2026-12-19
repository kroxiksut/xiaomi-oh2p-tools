"""Offline smoke checks: no device or real update.exe is opened."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
TOOLS = ROOT / "tools"


class SmokeTests(unittest.TestCase):
    def test_scripts_compile(self):
        for path in list(SCRIPTS.glob("*.py")) + list(TOOLS.glob("*.py")):
            source = path.read_text(encoding="utf-8")
            compile(source, str(path), "exec")

    def test_help_requires_no_device(self):
        for name in ("catch_burn_window.py", "oh2p_nand_backup.py", "verify_backup.py"):
            cp = subprocess.run([sys.executable, str(SCRIPTS / name), "--help"], capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, (name, cp.stderr))

    def test_backup_device_verbs_are_read_only(self):
        source = (SCRIPTS / "oh2p_nand_backup.py").read_text(encoding="utf-8")
        self.assertIn('self.run_tool(["identify"]', source)
        self.assertIn('argv = ["mread", "store", name, "normal"', source)
        self.assertNotIn('self.run_tool(["mwrite"]', source)
        self.assertNotIn('self.run_tool(["partition"]', source)
        self.assertNotIn('self.run_tool(["bulkcmd"]', source)

    def test_no_manifest_exit_code_two(self):
        with tempfile.TemporaryDirectory() as d:
            cp = subprocess.run([sys.executable, str(SCRIPTS / "verify_backup.py"), d], capture_output=True)
            self.assertEqual(cp.returncode, 2)

    def test_incomplete_backup_must_not_say_verified(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "pass1").mkdir()
            payload = b"not an image"
            (base / "pass1" / "boot0.bin").write_bytes(payload)
            manifest = {"partition_table_nominal": [{"name": "boot0", "nominal_size": len(payload)}],
                        "dumps": {"pass1": {"boot0": {"status": "ok", "size": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest()}}}}
            (base / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            cp = subprocess.run([sys.executable, str(SCRIPTS / "verify_backup.py"), str(base)],
                                capture_output=True, text=True)
            self.assertEqual(cp.returncode, 1, cp.stdout)
            self.assertIn("PROBLEMS FOUND", cp.stdout)


if __name__ == "__main__":
    unittest.main()
