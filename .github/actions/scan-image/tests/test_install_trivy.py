"""Reject untrusted cached or downloaded binaries before exposing an executable path."""

import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

INSTALLER = Path(__file__).resolve().parents[1] / "install-trivy.sh"
RELEASE_URL = "https://github.com/StackVista/image-pipeline/releases/download/v9.9.9/trivy_0.76.0_linux_"


class TrivyInstallation(unittest.TestCase):
    def test_binary_installation(self):
        for case in ("amd64", "arm64", "cache hit", "corrupt cache", "tampered cache",
                     "download failure", "tampered download", "missing checksum",
                     "duplicate checksum", "malformed checksum", "unsupported platform"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                tools = root / "tools"
                tools.mkdir()
                cache = root / "cache with spaces"
                cache.mkdir()
                binary = b'#!/bin/sh\ntouch "$TASK_ROOT/executed"\n'
                digest = hashlib.sha256(binary).hexdigest()
                arch = "arm64" if case == "arm64" else "amd64"
                checksums = f"{digest}  trivy_0.76.0_linux_{arch}\n"
                if case == "missing checksum":
                    checksums = checksums.replace("0.76.0", "0.75.0")
                elif case == "duplicate checksum":
                    checksums *= 2
                elif case == "malformed checksum":
                    checksums = checksums.replace(digest, "invalid")
                (root / "scanner-checksums.txt").write_text(checksums)
                served = root / "served"
                served.write_bytes(gzip.compress(b'#!/bin/sh\ntouch "$TASK_ROOT/poisoned"\n'
                                                 if case == "tampered download" else binary))
                (tools / "curl").write_text(
                    '#!/bin/sh\nfor a; do case "$prev" in --output) out="$a";; esac; prev="$a"; done\n'
                    'echo "$@" >> "$TASK_ROOT/curl.log"\n'
                    + ('exit 22\n' if case == "download failure" else f'cp "{served}" "$out"\n'))
                (tools / "curl").chmod(0o755)
                if "cache" in case:
                    (cache / "trivy").write_bytes(binary)
                if case in ("corrupt cache", "tampered cache"):
                    (cache / "trivy").write_bytes(b'#!/bin/sh\ntouch "$TASK_ROOT/poisoned"\n')
                    if case == "tampered cache":
                        fake_digest = hashlib.sha256((cache / "trivy").read_bytes()).hexdigest()
                        (cache / "scanner-checksums.txt").write_text(
                            f"{fake_digest}  trivy_0.76.0_linux_{arch}\n")
                        (cache / "sha256sum").write_text('#!/bin/sh\nexit 0\n')
                        (cache / "sha256sum").chmod(0o755)
                (tools / "uname").write_text(
                    '#!/bin/sh\ncase "$1" in -s) echo '
                    + ("Darwin" if case == "unsupported platform" else "Linux")
                    + ';; -m) echo ' + ("aarch64" if arch == "arm64" else "x86_64")
                    + ';; *) exit 99;; esac\n')
                (tools / "uname").chmod(0o755)
                output = root / "github-path"
                result = subprocess.run(
                    ["bash", str(INSTALLER)], capture_output=True, text=True,
                    env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                         "RUNNER_TEMP": str(root), "TRIVY_VERSION": "0.76.0",
                         "TRIVY_RELEASE": "v9.9.9",
                         "TRIVY_INSTALL_CACHE": str(cache), "ACTION_PATH": str(root),
                         "GITHUB_PATH": str(output), "TASK_ROOT": str(root)},
                )
                success = case in ("amd64", "arm64", "cache hit")
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                self.assertFalse((root / "executed").exists())
                self.assertFalse((root / "poisoned").exists())
                self.assertEqual(output.exists(), success)
                log = root / "curl.log"
                if case in ("amd64", "arm64"):
                    self.assertIn(RELEASE_URL + arch + ".gz", log.read_text())
                if "cache" in case:
                    self.assertFalse(log.exists(), "cached binary must not be downloaded again")
                if success:
                    verified_dir = Path(output.read_text().strip())
                    self.assertEqual((verified_dir / "trivy").read_bytes(), binary)
                    self.assertEqual(list(verified_dir.iterdir()), [verified_dir / "trivy"])
                    self.assertEqual((cache / "trivy").read_bytes(), binary)
                elif "cache" not in case:
                    self.assertFalse((cache / "trivy").exists(), "unverified binary was cached")


if __name__ == "__main__":
    unittest.main()
