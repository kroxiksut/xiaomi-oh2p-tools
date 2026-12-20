"""Offline unittest suite for the SSH-rootfs builder (no device, no real firmware needed)."""
import importlib.util
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def load_builder():
    spec = importlib.util.spec_from_file_location("build_ssh_rootfs", SCRIPTS / "build_ssh_rootfs.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = load_builder()

    def test_expected_changed_files_are_the_documented_eight(self):
        self.assertEqual(sorted(self.b.EXPECTED_CHANGED_FILES), [
            "bin/flash.sh", "bin/ota", "etc/init.d/dropbear", "etc/init.d/wireless",
            "etc/inittab", "etc/pam.d/common-auth", "etc/rc.local", "etc/shadow"])

    def test_make_hash_sha512_format(self):
        h1 = self.b.make_hash("correct horse battery staple", "sha512")
        h2 = self.b.make_hash("correct horse battery staple", "sha512")
        self.assertTrue(self.b.HASH_FORMATS["sha512"].match(h1), h1[:4] + "…")
        self.assertNotEqual(h1, h2, "salt must vary")

    def test_make_hash_md5_format(self):
        h = self.b.make_hash("correct horse battery staple", "md5")
        self.assertTrue(self.b.HASH_FORMATS["md5"].match(h), h[:3] + "…")

    def test_generated_password_is_long_and_unique(self):
        p1, p2 = self.b.generate_password(), self.b.generate_password()
        self.assertGreaterEqual(len(p1), 20)
        self.assertGreaterEqual(len(set(p1)), 10, "should use a wide alphabet")
        self.assertNotEqual(p1, p2)


class RepoHygieneTests(unittest.TestCase):
    """The repository must stay free of build secrets and binary artifacts."""

    @staticmethod
    def _scanned_files():
        for p in ROOT.rglob("*"):
            if ".git" in p.parts:
                continue
            # scenario scratch (stub backup runs create case_*/ and catch_*/ with fake dumps)
            if any(part.startswith(("case_", "catch_", "done_")) for part in p.parts):
                continue
            if p.is_file():
                yield p

    def test_no_binary_artifacts(self):
        banned = {".squashfs", ".bin", ".img", ".encrypt", ".dump"}
        found = [str(p) for p in self._scanned_files() if p.suffix.lower() in banned]
        self.assertEqual(found, [])

    def test_no_real_password_hashes_in_text(self):
        # a real sha512crypt/md5crypt hash must never appear in a tracked text file.
        # The one exception: the stock firmware's own public root hash, which the
        # 02-login patch replaces (it ships inside every official 1.62.41 image).
        stock = "$1$N0Iz0LLs$kZ5zG/Y2AUWHNE5I3ElWm1"
        patterns = [re.compile(r"\$6\$[A-Za-z0-9./]{8,16}\$[A-Za-z0-9./]{86}"),
                    re.compile(r"\$1\$[A-Za-z0-9./]{8,8}\$[A-Za-z0-9./]{22}")]
        for p in self._scanned_files():
            if p.suffix.lower() in (".pyc", ".cmd"):
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for rx in patterns:
                for m in rx.finditer(text):
                    self.assertEqual(m.group(0), stock,
                                     "%s contains a password hash that is not the public stock one" % p)

    def test_gitignore_protects_artifacts_and_secrets(self):
        gi = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for rule in ("*.squashfs", "*.log", "password", "rootfs-manifest.json"):
            self.assertIn(rule, gi)

    def test_patches_are_pinned_and_documented(self):
        for name in ("01-ssh", "02-login", "03-ota", "04-start"):
            self.assertTrue((ROOT / "patches" / (name + ".patch")).is_file(), name)
        self.assertTrue((ROOT / "patches" / "README.md").is_file())


if __name__ == "__main__":
    unittest.main()
