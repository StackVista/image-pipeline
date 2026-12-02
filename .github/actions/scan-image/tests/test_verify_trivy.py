"""Download release binaries and reject untrusted inputs before exposing PATH."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

VERIFIER = Path(__file__).resolve().parents[1] / "verify-trivy.sh"


class TrivyVerification(unittest.TestCase):
    def test_binary_verification(self):
        for case in ("amd64", "arm64", "cache hit", "corrupt cache", "tampered cache",
                     "download failure", "empty download", "corrupt download",
                     "missing checksum", "duplicate checksum", "malformed checksum",
                     "missing release", "duplicate release", "invalid release",
                     "unsupported platform", "candidate",
                     "corrupt candidate with cache", "missing candidate with cache"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                tools = root / "tools"
                tools.mkdir()
                cache = root / "cache with spaces"
                cache.mkdir()
                downloaded = root / "candidate"
                downloaded.mkdir(parents=True)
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
                release = "trivy-release v1.0.2\n"
                if case == "missing release":
                    release = "go-toolchain go1.27.4\n"
                elif case == "duplicate release":
                    release *= 2
                elif case == "invalid release":
                    release = "trivy-release ../../main\n"
                (root / "trivy-build.txt").write_text(release)
                target = cache / "trivy" if "cache" in case else downloaded / "trivy"
                target.write_bytes(binary)
                (root / "release-binary").write_bytes(binary)
                if case in ("corrupt cache", "tampered cache"):
                    target.write_bytes(b'#!/bin/sh\ntouch "$TASK_ROOT/poisoned"\n')
                    if case == "tampered cache":
                        fake_digest = hashlib.sha256(target.read_bytes()).hexdigest()
                        (cache / "scanner-checksums.txt").write_text(
                            f"{fake_digest}  trivy_0.76.0_linux_{arch}\n")
                        (cache / "sha256sum").write_text('#!/bin/sh\nexit 0\n')
                        (cache / "sha256sum").chmod(0o755)
                if case == "corrupt candidate with cache":
                    (downloaded / "trivy").write_bytes(b"corrupt candidate")
                (tools / "curl").write_text('''#!/bin/bash
set -eu
touch "$TASK_ROOT/download-called"
test "$TASK_CASE" != "download failure"
url="${@: -3:1}"
test "$url" = "https://github.com/StackVista/image-pipeline/releases/download/v1.0.2/trivy_0.76.0_linux_$TASK_ARCH"
while [ "$1" != --output ]; do shift; done
case "$TASK_CASE" in
  "empty download") : > "$2" ;;
  "corrupt download") echo corrupt > "$2" ;;
  *) cp "$TASK_ROOT/release-binary" "$2" ;;
esac
''')
                (tools / "curl").chmod(0o755)
                (tools / "go").write_text('#!/bin/sh\ntouch "$TASK_ROOT/build-called"\nexit 99\n')
                (tools / "go").chmod(0o755)
                (tools / "uname").write_text(
                    '#!/bin/sh\ncase "$1" in -s) echo '
                    + ("Darwin" if case == "unsupported platform" else "Linux")
                    + ';; -m) echo ' + ("aarch64" if arch == "arm64" else "x86_64")
                    + ';; *) exit 99;; esac\n')
                (tools / "uname").chmod(0o755)
                output = root / "github-path"
                result = subprocess.run(
                    ["bash", str(VERIFIER)], capture_output=True, text=True,
                    env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                         "RUNNER_TEMP": str(root), "TRIVY_VERSION": "0.76.0",
                         "TRIVY_INSTALL_CACHE": str(cache), "ACTION_PATH": str(root),
                         "GITHUB_PATH": str(output), "GITHUB_OUTPUT": str(root / "outputs"),
                         "TRIVY_BINARY": str(downloaded / "trivy") if "candidate" in case else "",
                         "TASK_ROOT": str(root), "TASK_CASE": case, "TASK_ARCH": arch},
                )
                success = case in ("amd64", "arm64", "cache hit", "candidate")
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                if case in ("missing release", "duplicate release", "invalid release"):
                    self.assertIn("::error::", result.stdout + result.stderr)
                self.assertEqual((root / "download-called").exists(), case in (
                    "amd64", "arm64", "download failure", "empty download", "corrupt download"))
                self.assertFalse((root / "executed").exists())
                self.assertFalse((root / "poisoned").exists())
                self.assertFalse((root / "build-called").exists())
                self.assertEqual(list(root.glob("trivy-download.*")), [])
                self.assertEqual(output.exists(), success)
                if success:
                    verified_dir = Path(output.read_text().strip())
                    self.assertEqual((verified_dir / "trivy").read_bytes(), binary)
                    self.assertEqual(list(verified_dir.iterdir()), [verified_dir / "trivy"])
                    self.assertEqual((cache / "trivy").read_bytes(), binary)
                    self.assertEqual((root / "outputs").read_text(), f"binary-path={verified_dir}/trivy\n")


if __name__ == "__main__":
    unittest.main()
