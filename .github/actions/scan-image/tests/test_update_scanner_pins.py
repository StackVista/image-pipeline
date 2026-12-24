"""Keep automated scanner version changes consistent with trusted checksums."""

import importlib.util
from pathlib import Path
import hashlib
import re
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[4] / "scripts/update-scanner-pins.py"
spec = importlib.util.spec_from_file_location("update_scanner_pins", SCRIPT)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)

ACTION = ("        TRIVY_VERSION: 0.76.0\n"
          "        TRIVY_RELEASE: v1.0.2\n"
          "        EVALUATOR_RELEASE: v1.0.1\n"
          "        GRYPE_VERSION: 0.118.0\n"
          "        TRIVY_VERSION: ${{ steps.paths.outputs.trivy_version }}\n"
          "        GRYPE_VERSION: ${{ steps.paths.outputs.grype_version }}\n")
PINS = (f'{"1"*64}  trivy_0.76.0_linux_amd64\n'
        f'{"2"*64}  trivy_0.76.0_linux_arm64\n'
        f'{"3"*64}  grype_0.118.0_linux_amd64.tar.gz\n'
        f'{"4"*64}  grype_0.118.0_linux_arm64.tar.gz\n'
        f'{"5"*64}  image-pipeline-evaluate_linux_amd64\n'
        f'{"6"*64}  image-pipeline-grype-vex_linux_amd64\n')
GRYPE_CHECKSUMS = (f'{"a"*64}  grype_0.119.0_linux_amd64.tar.gz\n'
                   f'{"b"*64}  grype_0.119.0_linux_arm64.tar.gz\n')


def evaluator_pins(release, toolchain):
    return {f"{name}_linux_{arch}": hashlib.sha256(f"{release} {toolchain} {name} {arch}".encode()).hexdigest()
            for name in updater.EVALUATOR_BINARIES for arch in ("amd64", "arm64")}


class ScannerPinUpdates(unittest.TestCase):
    def run_update(self, root, *args, build_error=None, grype_checksums=GRYPE_CHECKSUMS, **kwargs):
        built = []
        self.evaluator_builds = []

        def build_evaluator():
            action, toolchain = (root / "action.yml").read_text(), (root / "go-toolchain").read_text()
            self.evaluator_builds.append((action, toolchain))
            release = re.search(r"EVALUATOR_RELEASE: (\S+)", action).group(1)
            return evaluator_pins(release, toolchain)

        def build(version):
            built.append(((root / "action.yml").read_text(), (root / "go-toolchain").read_text()))
            if build_error:
                raise build_error
            return {f"trivy_{version}_linux_{arch}": digit * 64 for arch, digit in (("amd64", "c"), ("arm64", "d"))}

        with patch.object(updater, "ACTION_DIR", root), patch.object(updater, "TRIVY_DIR", root), \
                patch.object(updater, "build_trivy", side_effect=build), \
                patch.object(updater, "build_evaluator", side_effect=build_evaluator), \
                patch.object(updater, "next_release", return_value="v1.0.7") as release, \
                patch.object(updater, "download", return_value=grype_checksums.encode()):
            updater.update_scanners(*args, **kwargs)
        self.release_calls = release.call_args_list
        return built

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        (self.root / "action.yml").write_text(ACTION)
        (self.root / "scanner-checksums.txt").write_text(PINS)
        (self.root / "go-toolchain").write_text("go1.27.4\n")

    def tearDown(self):
        self.directory.cleanup()

    def pins(self):
        return dict(line.split()[::-1] for line in (self.root / "scanner-checksums.txt").read_text().splitlines())

    def assert_unchanged(self):
        self.assertEqual((self.root / "action.yml").read_text(), ACTION)
        self.assertEqual((self.root / "scanner-checksums.txt").read_text(), PINS)
        self.assertEqual((self.root / "go-toolchain").read_text(), "go1.27.4\n")

    def test_unchanged(self):
        self.assertEqual(self.run_update(self.root, "v0.76.0", "0.118.0"), [])
        self.assert_unchanged()

    def test_trivy_bump_rebuilds_with_new_inputs_and_next_release(self):
        built = self.run_update(self.root, "v0.77.0", "0.118.0", go_toolchain="go1.27.5")
        self.assertEqual(len(built), 1)
        self.assertIn("        TRIVY_VERSION: 0.77.0\n", built[0][0])
        self.assertEqual(built[0][1], "go1.27.5\n")
        self.assertIn("        TRIVY_RELEASE: v1.0.7\n", (self.root / "action.yml").read_text())
        self.assertEqual([c.args for c in self.release_calls], [("v1.0.2",), ("v1.0.1",)])
        pins = self.pins()
        self.assertEqual(pins["trivy_0.77.0_linux_amd64"], "c" * 64)
        self.assertNotIn("trivy_0.76.0_linux_amd64", pins)
        self.assertEqual(pins["grype_0.118.0_linux_amd64.tar.gz"], "3" * 64)

    def test_toolchain_or_patch_change_rebuilds(self):
        self.assertEqual(len(self.run_update(self.root, "v0.76.0", "0.118.0", go_toolchain="go1.27.5")), 1)
        (self.root / "action.yml").write_text(ACTION)
        (self.root / "go-toolchain").write_text("go1.27.4\n")
        self.assertEqual(len(self.run_update(self.root, "v0.76.0", "0.118.0", trivy_release="v2.0.0",
                                             rebuild_trivy=True)), 1)
        self.assertIn("        TRIVY_RELEASE: v2.0.0\n", (self.root / "action.yml").read_text())

    def test_evaluator_rebuilds_on_request_or_toolchain_change_only(self):
        self.run_update(self.root, "v0.77.0", "0.118.0")
        self.assertEqual(self.evaluator_builds, [])
        self.assertEqual(self.pins()["image-pipeline-evaluate_linux_amd64"], "5" * 64)

    def test_stale_evaluator_pins_move_to_the_next_release(self):
        self.assertEqual(self.run_update(self.root, rebuild_evaluator=True), [])
        self.assertEqual([b[0].count("EVALUATOR_RELEASE: v1.0.7") for b in self.evaluator_builds], [0, 1])
        action = (self.root / "action.yml").read_text()
        self.assertIn("        EVALUATOR_RELEASE: v1.0.7\n", action)
        self.assertIn("        TRIVY_RELEASE: v1.0.2\n", action)
        pins = self.pins()
        self.assertEqual({n: d for n, d in pins.items() if n.startswith("image-pipeline-")},
                         evaluator_pins("v1.0.7", "go1.27.4\n"))
        self.assertEqual(pins["trivy_0.76.0_linux_amd64"], "1" * 64)

    def test_current_evaluator_pins_are_left_alone(self):
        pins = "".join(line for line in PINS.splitlines(keepends=True) if "image-pipeline-" not in line)
        pins += "".join(f"{d}  {n}\n" for n, d in evaluator_pins("v1.0.1", "go1.27.4\n").items())
        (self.root / "scanner-checksums.txt").write_text(pins)
        self.run_update(self.root, rebuild_evaluator=True)
        self.assertEqual(len(self.evaluator_builds), 1)
        self.assertEqual(self.release_calls, [])
        self.assertEqual((self.root / "action.yml").read_text(), ACTION)
        self.assertEqual((self.root / "scanner-checksums.txt").read_text(), pins)

    def test_toolchain_change_rebuilds_the_evaluator(self):
        self.run_update(self.root, "v0.76.0", "0.118.0", go_toolchain="go1.27.5", evaluator_release="v2.0.0")
        self.assertEqual(self.evaluator_builds[-1][1], "go1.27.5\n")
        self.assertIn("        EVALUATOR_RELEASE: v2.0.0\n", (self.root / "action.yml").read_text())
        self.assertEqual(self.pins()["image-pipeline-grype-vex_linux_arm64"],
                         evaluator_pins("v2.0.0", "go1.27.5\n")["image-pipeline-grype-vex_linux_arm64"])

    def test_grype_bump_keeps_trivy(self):
        self.assertEqual(self.run_update(self.root, "v0.76.0", "0.119.0"), [])
        pins = self.pins()
        self.assertEqual(pins["grype_0.119.0_linux_arm64.tar.gz"], "b" * 64)
        self.assertEqual(pins["trivy_0.76.0_linux_amd64"], "1" * 64)
        self.assertIn("        TRIVY_RELEASE: v1.0.2\n", (self.root / "action.yml").read_text())

    def test_dry_run_skips_the_trivy_build(self):
        self.assertEqual(self.run_update(self.root, "v0.77.0", "0.118.0", go_toolchain="go1.27.5", dry_run=True), [])
        self.assert_unchanged()
        self.run_update(self.root, "v0.77.0", "0.119.0", go_toolchain="go1.27.5", dry_run=True)
        self.assertEqual((self.root / "go-toolchain").read_text(), "go1.27.4\n")
        self.assertIn("        TRIVY_VERSION: 0.76.0\n", (self.root / "action.yml").read_text())
        self.assertEqual(self.pins()["grype_0.119.0_linux_amd64.tar.gz"], "a" * 64)

    def test_next_release_keeps_an_unpublished_pin(self):
        tags = "x\trefs/tags/v1.0.0\nx\trefs/tags/v1.0.1\nx\trefs/tags/v1.0.10\n"
        result = type("R", (), {"stdout": tags})
        with patch.object(updater.subprocess, "run", return_value=result):
            self.assertEqual(updater.next_release("v1.0.11"), "v1.0.11")
            self.assertEqual(updater.next_release("v1.0.1"), "v1.0.11")

    def test_failures_leave_files_unchanged(self):
        for args, kwargs in (
            (("v0.77.0", "0.119.0"), {"build_error": OSError("build failed")}),
            (("v0.77.0", "0.119.0"), {"grype_checksums": ""}),
            (("v0.77.0; echo unsafe", "0.118.0"), {}),
            (("v0.77.0", "0.118.0"), {"go_toolchain": "latest"}),
            (("v0.77.0", "0.118.0"), {"trivy_release": "next"}),
            (("v0.76.0", "0.118.0"), {"rebuild_evaluator": True, "evaluator_release": "next"}),
        ):
            with self.subTest(args=args, kwargs=kwargs):
                with self.assertRaises((ValueError, OSError)):
                    self.run_update(self.root, *args, **kwargs)
                self.assert_unchanged()


if __name__ == "__main__":
    unittest.main()
