"""Reject untrusted candidate or downloaded evaluator binaries before exposing an executable path."""

import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

INSTALLER = Path(__file__).resolve().parents[1] / "install-evaluator.sh"
RELEASE_URL = "https://github.com/StackVista/image-pipeline/releases/download/v9.9.9/"
NAMES = ("image-pipeline-evaluate", "image-pipeline-grype-vex")


class EvaluatorInstallation(unittest.TestCase):
    def test_binary_installation(self):
        for case in ("amd64", "arm64", "seeded candidate", "tampered candidate", "download failure",
                     "tampered download", "missing checksum", "duplicate checksum", "unsupported platform"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                tools = root / "tools"
                tools.mkdir()
                candidates = root / "candidates with spaces"
                arch = "arm64" if case == "arm64" else "amd64"
                binaries = {name: f'#!/bin/sh\ntouch "$TASK_ROOT/executed-{name}"\n'.encode() for name in NAMES}
                checksums = "".join(f"{hashlib.sha256(binary).hexdigest()}  {name}_linux_{arch}\n"
                                    for name, binary in binaries.items())
                if case == "missing checksum":
                    checksums = checksums.splitlines(keepends=True)[0]
                elif case == "duplicate checksum":
                    checksums *= 2
                (root / "scanner-checksums.txt").write_text(checksums)
                served = root / "served"
                served.mkdir()
                for name, binary in binaries.items():
                    content = b'#!/bin/sh\ntouch "$TASK_ROOT/poisoned"\n' if case == "tampered download" else binary
                    (served / f"{name}_linux_{arch}.gz").write_bytes(gzip.compress(content))
                (tools / "curl").write_text(
                    '#!/bin/sh\nfor a; do case "$prev" in --output) out="$a";; esac; prev="$a"; url="$a"; done\n'
                    'for a; do case "$a" in https://*) url="$a";; esac; done\n'
                    'echo "$url" >> "$TASK_ROOT/curl.log"\n'
                    + ('exit 22\n' if case == "download failure" else f'cp "{served}/${{url##*/}}" "$out"\n'))
                (tools / "curl").chmod(0o755)
                if "candidate" in case:
                    candidates.mkdir()
                    for name, binary in binaries.items():
                        (candidates / name).write_bytes(b'#!/bin/sh\ntouch "$TASK_ROOT/poisoned"\n'
                                                   if case == "tampered candidate" else binary)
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
                         "RUNNER_TEMP": str(root), "EVALUATOR_RELEASE": "v9.9.9",
                         "EVALUATOR_CANDIDATE_DIR": str(candidates), "ACTION_PATH": str(root),
                         "GITHUB_PATH": str(output), "TASK_ROOT": str(root)},
                )
                success = case in ("amd64", "arm64", "seeded candidate")
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                self.assertFalse(any(root.glob("executed-*")))
                self.assertFalse((root / "poisoned").exists())
                self.assertEqual(output.exists(), success)
                log = root / "curl.log"
                if case in ("amd64", "arm64"):
                    self.assertEqual(log.read_text().split(),
                                     [f"{RELEASE_URL}{name}_linux_{arch}.gz" for name in NAMES])
                if "candidate" in case:
                    self.assertFalse(log.exists(), "seeded candidates must not be downloaded")
                if success:
                    verified_dir = Path(output.read_text().strip())
                    self.assertEqual(sorted(p.name for p in verified_dir.iterdir()), sorted(NAMES))
                    for name, binary in binaries.items():
                        self.assertEqual((verified_dir / name).read_bytes(), binary)
                if "candidate" in case:
                    self.assertEqual(sorted(p.name for p in candidates.iterdir()), sorted(NAMES))
                    if case == "seeded candidate":
                        for name, binary in binaries.items():
                            self.assertEqual((candidates / name).read_bytes(), binary)
                else:
                    self.assertFalse(candidates.exists(), "downloads must not be written to the candidate directory")


if __name__ == "__main__":
    unittest.main()
