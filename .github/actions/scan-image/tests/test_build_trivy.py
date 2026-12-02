"""Build patched Trivy only from pinned, checksum-verified inputs."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

BUILDER = Path(__file__).resolve().parents[1] / "build-trivy.sh"
MODULE_SUM = "h1:" + "A" * 43 + "="
PATCH = """diff --git a/pkg/vex/csaf.go b/pkg/vex/csaf.go
--- a/pkg/vex/csaf.go
+++ b/pkg/vex/csaf.go
@@ -1 +1 @@
-stock
+patched
"""
ENV_KEYS = ("GOTOOLCHAIN", "GOPROXY", "GOSUMDB", "GONOSUMDB", "GOFLAGS", "GOINSECURE",
            "CGO_ENABLED", "GOOS", "GOARCH", "GOMODCACHE", "UNTRUSTED")

FAKE_GO = r"""#!/bin/bash
set -euo pipefail
root=@ROOT@
case "$1" in
  mod)
    dir="${GOMODCACHE}/github.com/aquasecurity/trivy@v0.76.0"
    [ "$(cat "$root/case")" = "outside module cache" ] && dir="$root/elsewhere"
    mkdir -p "$dir/pkg/vex"
    echo stock > "$dir/pkg/vex/csaf.go"
    [ "$(cat "$root/case")" = "patch does not apply" ] && echo other > "$dir/pkg/vex/csaf.go"
    chmod -R a-w "$dir"
    error=""
    [ "$(cat "$root/case")" = "download error" ] && error="not found"
    printf '{"Dir":"%s","Sum":"%s","Error":"%s"}\n' "$dir" "$(cat "$root/sum")" "$error"
    ;;
  env) echo amd64 ;;
  test) touch "$root/tested" ;;
  build)
    shift
    while [ "$1" != "-o" ]; do shift; done
    printf '#!/bin/sh\ntouch %s/executed\n# %s\n' "$root" "$(cat pkg/vex/csaf.go)" > "$2"
    for key in @KEYS@; do printf '%s=%s\n' "$key" "${!key:-}"; done > "$root/build-env"
    ;;
  *) exit 99 ;;
esac
"""


class TrivyBuild(unittest.TestCase):
    def run_case(self, case):
        directory = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", directory])
        self.addCleanup(subprocess.run, ["chmod", "-R", "u+w", directory])
        root = Path(directory)
        tools, action, runner_temp = root / "tools", root / "action", root / "runner temp"
        for path in (tools, action, runner_temp):
            path.mkdir()
        (root / "case").write_text(case)
        (root / "sum").write_text("h1:" + "B" * 43 + "=" if case == "module sum mismatch" else MODULE_SUM)
        go = tools / "go"
        go.write_text(FAKE_GO.replace("@ROOT@", repr(str(root))).replace("@KEYS@", " ".join(ENV_KEYS)))
        go.chmod(0o755)
        (tools / "uname").write_text(
            '#!/bin/sh\ncase "$1" in -s) echo '
            + ("Darwin" if case == "unsupported platform" else "Linux")
            + ';; -m) echo x86_64;; *) exit 99;; esac\n')
        (tools / "uname").chmod(0o755)
        (action / "trivy-vex.patch").write_text(PATCH + ("+tampered\n" if case == "patch digest mismatch" else ""))
        digest = hashlib.sha256(PATCH.encode()).hexdigest()
        pins = f"trivy-module-sum {MODULE_SUM}\ngo-toolchain go1.27.4\ntrivy-patch-sha256 {digest}\n"
        if case == "duplicate pin":
            pins += "go-toolchain go1.27.5\n"
        elif case == "missing pin":
            pins = pins.replace("go-toolchain go1.27.4\n", "")
        elif case == "malformed toolchain":
            pins = pins.replace("go1.27.4", "go1.27.4;id")
        (action / "trivy-build.txt").write_text(pins)
        env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
               "RUNNER_TEMP": str(runner_temp), "ACTION_PATH": str(action),
               "TRIVY_VERSION": "0.76.0; id" if case == "invalid version" else "0.76.0",
               "GOFLAGS": "-mod=mod", "GOPROXY": "https://proxy.invalid", "GOSUMDB": "off",
               "GONOSUMDB": "*", "GOINSECURE": "*", "UNTRUSTED": "1"}
        if case == "arm64":
            env["TRIVY_GOARCH"] = "arm64"
        if case == "with tests":
            env["TRIVY_BUILD_TEST"] = "true"
        result = subprocess.run(["bash", str(BUILDER)], capture_output=True, text=True, env=env)
        return root, runner_temp, result

    def test_successful_builds(self):
        for case, arch in (("native", "amd64"), ("arm64", "arm64"), ("with tests", "amd64")):
            with self.subTest(case=case):
                root, runner_temp, result = self.run_case(case)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                output = runner_temp / "image-pipeline-trivy-build/trivy"
                self.assertIn("# patched", output.read_text())
                self.assertFalse((root / "executed").exists())
                self.assertEqual((root / "tested").exists(), case == "with tests")
                build_env = dict(line.split("=", 1) for line in (root / "build-env").read_text().splitlines())
                self.assertEqual(build_env["GOTOOLCHAIN"], "go1.27.4")
                self.assertEqual(build_env["GOPROXY"], "https://proxy.golang.org")
                self.assertEqual(build_env["GOSUMDB"], "sum.golang.org")
                self.assertEqual(build_env["GOFLAGS"], "-mod=readonly")
                self.assertEqual(build_env["CGO_ENABLED"], "0")
                self.assertEqual((build_env["GOOS"], build_env["GOARCH"]), ("linux", arch))
                for key in ("GONOSUMDB", "GOINSECURE", "UNTRUSTED"):
                    self.assertEqual(build_env[key], "")
                self.assertTrue(build_env["GOMODCACHE"].startswith(str(runner_temp)))
                self.assertEqual([path.name for path in runner_temp.iterdir()], ["image-pipeline-trivy-build"])

    def test_rejected_inputs(self):
        for case, message in (
                ("patch digest mismatch", "computed checksum did NOT match"),
                ("module sum mismatch", "Trivy module sum does not match"),
                ("download error", "Trivy module download failed"),
                ("outside module cache", "Unexpected Trivy module location"),
                ("patch does not apply", "patch does not apply"),
                ("duplicate pin", "Expected one 'go-toolchain' entry"),
                ("missing pin", "Expected one 'go-toolchain' entry"),
                ("malformed toolchain", "Malformed Go toolchain"),
                ("invalid version", "Invalid Trivy version"),
                ("unsupported platform", "Unsupported Trivy installation platform")):
            with self.subTest(case=case):
                root, runner_temp, result = self.run_case(case)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)
                self.assertFalse((runner_temp / "image-pipeline-trivy-build/trivy").exists())
                self.assertFalse((root / "executed").exists())
                self.assertEqual(list(runner_temp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
