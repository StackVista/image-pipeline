"""Keep automated scanner version changes consistent with trusted checksums."""

import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[4] / "scripts/update-scanner-pins.py"
spec = importlib.util.spec_from_file_location("update_scanner_pins", SCRIPT)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)

OLD_SUM = "h1:" + "A" * 43 + "="
NEW_SUM = "h1:" + "B" * 43 + "="
PATCH = b"diff --git a/x b/x\n"


def built(version, arch, toolchain, patch_digest, module_sum):
    return f"{version} {arch} {toolchain} {patch_digest} {module_sum}".encode()


def fake_build(version, build_pins, arch, output, test=False):
    pins = updater.read_pins(Path(build_pins))
    output.write_bytes(built(version, arch, pins["go-toolchain"],
                             pins["trivy-patch-sha256"], pins["trivy-module-sum"]))


class Fixture:
    def __init__(self, root):
        self.root = root
        self.action = root / "action.yml"
        self.action_text = ("        TRIVY_VERSION: 0.76.0\n"
                            "        GRYPE_VERSION: 0.118.0\n"
                            "        GRYPE_VERSION: ${{ steps.paths.outputs.grype_version }}\n")
        self.action.write_text(self.action_text)
        self.patch = root / "trivy-vex.patch"
        self.patch.write_bytes(PATCH)
        patch_digest = hashlib.sha256(PATCH).hexdigest()
        self.build = root / "trivy-build.txt"
        self.build_text = (f"trivy-module-sum {OLD_SUM}\ngo-toolchain go1.27.4\n"
                           f"trivy-patch-sha256 {patch_digest}\ntrivy-release v1.0.2\n")
        self.build.write_text(self.build_text)
        self.checksums = root / "scanner-checksums.txt"
        self.checksum_text = "".join(
            f"{hashlib.sha256(built('0.76.0', arch, 'go1.27.4', patch_digest, OLD_SUM)).hexdigest()}"
            f"  trivy_0.76.0_linux_{arch}\n" for arch in updater.ARCHES) + (
            f'{"3"*64}  grype_0.118.0_linux_amd64.tar.gz\n'
            f'{"4"*64}  grype_0.118.0_linux_arm64.tar.gz\n')
        self.checksums.write_text(self.checksum_text)

    def unchanged(self):
        return (self.action.read_text() == self.action_text
                and self.build.read_text() == self.build_text
                and self.checksums.read_text() == self.checksum_text)

    def pins(self):
        return dict(line.split()[::-1] for line in self.checksums.read_text().splitlines())


GRYPE_CHECKSUMS = "".join(f"{digit*64}  grype_0.119.0_linux_{arch}.tar.gz\n"
                          for arch, digit in (("amd64", "a"), ("arm64", "b")))


class ScannerPinUpdates(unittest.TestCase):
    def run_update(self, root, trivy, grype, case, toolchain=None):
        grype_checksums = GRYPE_CHECKSUMS
        if case == "missing grype checksum":
            grype_checksums = GRYPE_CHECKSUMS.splitlines(True)[0]
        elif case == "duplicate grype checksum":
            grype_checksums += GRYPE_CHECKSUMS.splitlines(True)[0]
        elif case == "malformed grype checksum":
            grype_checksums = GRYPE_CHECKSUMS.replace("a" * 64, "invalid")

        def download(url):
            if case == "late download failure":
                raise OSError("download failed")
            self.assertEqual(url, "https://github.com/anchore/grype/releases/download/"
                                  "v0.119.0/grype_0.119.0_checksums.txt")
            return grype_checksums.encode()

        def build(*args, **kwargs):
            if case == "build failure":
                raise subprocess.CalledProcessError(1, "build-trivy.sh")
            fake_build(*args, **kwargs)

        with patch.object(updater, "ACTION_DIR", root), \
                patch.object(updater, "download", side_effect=download) as fetch, \
                patch.object(updater, "trivy_module_sum", return_value=NEW_SUM) as module_sum, \
                patch.object(updater, "next_trivy_release", return_value="v1.0.3"), \
                patch.object(updater, "build_trivy", side_effect=build) as builder:
            updater.update_scanners(trivy, grype, toolchain)
        return fetch, module_sum, builder

    def test_successful_updates(self):
        for case in ("both", "trivy only", "grype only", "unchanged", "patch changed",
                     "toolchain changed"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory))
                trivy = "v0.77.0" if case in ("both", "trivy only") else "v0.76.0"
                grype = "0.119.0" if case in ("both", "grype only") else "0.118.0"
                toolchain = "go1.27.5" if case == "toolchain changed" else None
                if case == "patch changed":
                    fixture.patch.write_bytes(PATCH + b"+changed\n")
                fetch, module_sum, builder = self.run_update(
                    fixture.root, trivy, grype, case, toolchain)
                if case == "unchanged":
                    fetch.assert_not_called()
                    builder.assert_not_called()
                    self.assertTrue(fixture.unchanged())
                    continue
                build_pins = updater.read_pins(fixture.build)
                trivy_version = trivy.removeprefix("v")
                self.assertIn(f"        TRIVY_VERSION: {trivy_version}\n", fixture.action.read_text())
                self.assertIn(f"        GRYPE_VERSION: {grype}\n", fixture.action.read_text())
                self.assertIn("        GRYPE_VERSION: ${{ steps.paths.outputs.grype_version }}",
                              fixture.action.read_text())
                pins = fixture.pins()
                self.assertEqual(len(pins), 4)
                if case == "grype only":
                    builder.assert_not_called()
                    self.assertEqual(fixture.build.read_text(), fixture.build_text)
                else:
                    self.assertEqual([(call.args[2], call.kwargs["test"]) for call in builder.call_args_list],
                                     [("amd64", True), ("arm64", False)])
                    expected_sum = NEW_SUM if trivy_version != "0.76.0" else OLD_SUM
                    self.assertEqual(module_sum.called, trivy_version != "0.76.0")
                    self.assertEqual(build_pins["trivy-module-sum"], expected_sum)
                    self.assertEqual(build_pins["go-toolchain"], toolchain or "go1.27.4")
                    self.assertEqual(build_pins["trivy-release"], "v1.0.3")
                    self.assertEqual(build_pins["trivy-patch-sha256"],
                                     hashlib.sha256(fixture.patch.read_bytes()).hexdigest())
                    for arch in updater.ARCHES:
                        self.assertEqual(pins[f"trivy_{trivy_version}_linux_{arch}"], hashlib.sha256(
                            built(trivy_version, arch, build_pins["go-toolchain"],
                                  build_pins["trivy-patch-sha256"], expected_sum)).hexdigest())
                if case in ("both", "grype only"):
                    self.assertEqual(pins["grype_0.119.0_linux_amd64.tar.gz"], "a" * 64)
                    self.assertEqual(pins["grype_0.119.0_linux_arm64.tar.gz"], "b" * 64)
                else:
                    self.assertEqual(pins["grype_0.118.0_linux_amd64.tar.gz"], "3" * 64)

    def test_failures_leave_pins_unchanged(self):
        for case in ("invalid version", "invalid toolchain", "missing declaration",
                     "build failure", "missing grype checksum", "duplicate grype checksum",
                     "malformed grype checksum", "late download failure"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory))
                if case == "missing declaration":
                    fixture.action_text = fixture.action_text.replace("        TRIVY_VERSION: 0.76.0\n", "")
                    fixture.action.write_text(fixture.action_text)
                trivy = "v0.77.0; echo unsafe" if case == "invalid version" else "v0.77.0"
                toolchain = "go1.27.5; echo unsafe" if case == "invalid toolchain" else None
                with self.assertRaises((ValueError, OSError, subprocess.CalledProcessError)):
                    self.run_update(fixture.root, trivy, "0.119.0", case, toolchain)
                self.assertTrue(fixture.unchanged())

    def test_check_trivy_build(self):
        for case in ("matching", "mismatch", "stale patch pin"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory))
                if case == "mismatch":
                    fixture.checksums.write_text(fixture.checksum_text.replace(
                        fixture.checksum_text[:64], "0" * 64, 1))
                elif case == "stale patch pin":
                    fixture.patch.write_bytes(PATCH + b"+changed\n")
                with patch.object(updater, "ACTION_DIR", fixture.root), \
                        patch.object(updater, "build_trivy", side_effect=fake_build):
                    if case == "matching":
                        output_dir = fixture.root / "release"
                        updater.check_trivy_build(output_dir)
                        self.assertEqual(sorted(p.name for p in output_dir.iterdir()),
                                         [f"trivy_0.76.0_linux_{arch}" for arch in updater.ARCHES])
                        for path in output_dir.iterdir():
                            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                                             fixture.pins()[path.name])
                    else:
                        with self.assertRaises(ValueError):
                            updater.check_trivy_build(fixture.root / "release")
                        self.assertFalse((fixture.root / "release").exists())

    def test_release_selection(self):
        tags = "a refs/tags/v1.2.3\nb refs/tags/v1.1.9\nc refs/tags/v1.3.0-rc1\n"
        with patch.object(updater.subprocess, "check_output", return_value=tags):
            self.assertEqual(updater.next_trivy_release(), "v1.2.4")
        with patch.object(updater.subprocess, "check_output", return_value="a refs/tags/v1.3.0-rc1\n"):
            with self.assertRaises(ValueError):
                updater.next_trivy_release()
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            with patch.object(updater, "ACTION_DIR", fixture.root), \
                    patch.object(updater, "build_trivy", side_effect=fake_build), \
                    patch.object(updater, "next_trivy_release") as next_release:
                updater.update_scanners("0.76.0", "0.118.0", trivy_release="v1.1.0")
                self.assertEqual(updater.read_pins(fixture.build)["trivy-release"], "v1.1.0")
                next_release.assert_not_called()
                with self.assertRaises(ValueError):
                    updater.update_scanners("0.76.0", "0.118.0", trivy_release="main")

    def test_published_release_assets(self):
        for case in ("matching", "older pin", "future pin", "invalid tag", "missing asset",
                     "wrong binary", "missing architecture"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory))
                tag = "v1.0.3" if case == "older pin" else "v1.0.2"
                if case == "future pin":
                    tag = "v1.0.1"
                elif case == "invalid tag":
                    tag = "main"
                elif case == "missing architecture":
                    fixture.checksums.write_text(fixture.checksum_text.splitlines()[0] + "\n")
                pins = updater.read_pins(fixture.build)

                def download(url):
                    arch = url.rsplit("_", 1)[-1]
                    self.assertIn(arch, updater.ARCHES)
                    self.assertIn(url.split("/")[-2], ("v1.0.2", tag))
                    if case == "missing asset":
                        raise OSError("not found")
                    if case == "wrong binary":
                        return b"untrusted"
                    return built("0.76.0", arch, pins["go-toolchain"],
                                 pins["trivy-patch-sha256"], pins["trivy-module-sum"])

                with patch.object(updater, "ACTION_DIR", fixture.root), \
                        patch.object(updater, "download", side_effect=download) as fetch:
                    if case in ("matching", "older pin"):
                        updater.check_trivy_release(tag)
                        self.assertEqual(fetch.call_count, 4 if case == "older pin" else 2)
                    else:
                        with self.assertRaises((ValueError, OSError)):
                            updater.check_trivy_release(tag)
                        if case in ("future pin", "invalid tag", "missing architecture"):
                            fetch.assert_not_called()

    def test_future_release_pin_stops_build(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            with patch.object(updater, "ACTION_DIR", fixture.root), \
                    patch.object(updater, "build_trivy") as builder:
                with self.assertRaises(ValueError):
                    updater.check_trivy_build(release_tag="v1.0.1")
                builder.assert_not_called()

    def test_missing_older_release_stops_build(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory))
            with patch.object(updater, "ACTION_DIR", fixture.root), \
                    patch.object(updater, "build_trivy") as builder, \
                    patch.object(updater, "download", side_effect=OSError("not found")):
                with self.assertRaises(OSError):
                    updater.check_trivy_build(release_tag="v1.0.3")
                builder.assert_not_called()


if __name__ == "__main__":
    unittest.main()
