#!/usr/bin/env python3
"""Update scanner versions and their independently verified checksum pins."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.request

ACTION_DIR = Path(__file__).resolve().parents[1] / ".github/actions/scan-image"
ARCHES = ("amd64", "arm64")


def download(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def read_pins(path):
    pins = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) != 2 or fields[0] in pins:
            raise ValueError(f"Malformed or duplicate entry in {path.name}: {line!r}")
        pins[fields[0]] = fields[1]
    return pins


def write_pins(path, pins):
    path.write_text("".join(f"{key} {value}\n" for key, value in pins.items()))


def trivy_module_sum(version):
    # build-trivy.sh re-verifies this against the Go checksum database before building.
    module = "github.com/aquasecurity/trivy"
    lines = download(f"https://sum.golang.org/lookup/{module}@v{version}").decode().splitlines()
    sums = [fields[2] for fields in (line.split() for line in lines)
            if len(fields) == 3 and fields[:2] == [module, f"v{version}"]]
    if len(sums) != 1 or not re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", sums[0]):
        raise ValueError(f"Expected one module sum for {module}@v{version}")
    return sums[0]


def build_trivy(version, build_pins, arch, output, test=False):
    with tempfile.TemporaryDirectory() as runner_temp:
        subprocess.run(
            ["bash", str(ACTION_DIR / "build-trivy.sh")], check=True,
            env={"PATH": os.environ["PATH"], "HOME": runner_temp, "RUNNER_TEMP": runner_temp,
                 "TRIVY_VERSION": version, "ACTION_PATH": str(ACTION_DIR),
                 "TRIVY_BUILD_PINS": str(build_pins), "TRIVY_GOARCH": arch,
                 "TRIVY_BUILD_OUTPUT": str(output), "TRIVY_BUILD_TEST": str(test).lower()})


def trivy_binary_pins(version, build_pins, output_dir=None):
    pins = {}
    with tempfile.TemporaryDirectory() as directory:
        for arch in ARCHES:
            name = f"trivy_{version}_linux_{arch}"
            output = Path(directory) / name
            build_trivy(version, build_pins, arch, output, test=arch == ARCHES[0])
            pins[name] = hashlib.sha256(output.read_bytes()).hexdigest()
            if output_dir is not None:
                Path(output_dir).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(output, Path(output_dir) / name)
    return pins


def next_trivy_release():
    latest = json.loads(download(
        "https://api.github.com/repos/StackVista/image-pipeline/releases/latest"))["tag_name"]
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", latest)
    if match is None:
        raise ValueError(f"Expected a stable image-pipeline release: {latest}")
    major, minor, patch = map(int, match.groups())
    return f"v{major}.{minor}.{patch + 1}"


def update_scanners(trivy_version, grype_version, go_toolchain=None, trivy_release=None):
    action_path = ACTION_DIR / "action.yml"
    checksum_path = ACTION_DIR / "scanner-checksums.txt"
    build_path = ACTION_DIR / "trivy-build.txt"
    action = action_path.read_text()
    pins = dict(line.split()[::-1] for line in checksum_path.read_text().splitlines())
    build = read_pins(build_path)
    new_build = dict(build)
    changed = False
    for scanner, requested in (("trivy", trivy_version), ("grype", grype_version)):
        version = requested.removeprefix("v")
        if not re.fullmatch(r"0\.\d+\.\d+", version):
            raise ValueError(f"Invalid {scanner} version: {requested}")
        pattern = rf"^        {scanner.upper()}_VERSION: (0\.\d+\.\d+)$"
        matches = re.findall(pattern, action, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError(f"Expected one {scanner} version declaration")
        if scanner == "trivy":
            if go_toolchain is not None:
                if not re.fullmatch(r"go1\.\d+\.\d+", go_toolchain):
                    raise ValueError(f"Invalid Go toolchain: {go_toolchain}")
                new_build["go-toolchain"] = go_toolchain
            new_build["trivy-patch-sha256"] = hashlib.sha256(
                (ACTION_DIR / "trivy-vex.patch").read_bytes()).hexdigest()
            if (matches[0] == version and new_build == build
                    and trivy_release in (None, build.get("trivy-release"))):
                continue
            release = trivy_release or next_trivy_release()
            if not re.fullmatch(r"v\d+\.\d+\.\d+", release):
                raise ValueError(f"Invalid Trivy binary release: {release}")
            new_build["trivy-release"] = release
            if matches[0] != version:
                new_build["trivy-module-sum"] = trivy_module_sum(version)
            with tempfile.TemporaryDirectory() as directory:
                candidate = Path(directory) / "trivy-build.txt"
                write_pins(candidate, new_build)
                new_pins = trivy_binary_pins(version, candidate)
        else:
            if matches[0] == version:
                continue
            release = f"https://github.com/anchore/grype/releases/download/v{version}"
            checksums = download(f"{release}/grype_{version}_checksums.txt").decode().splitlines()
            new_pins = {}
            for arch in ARCHES:
                archive = f"grype_{version}_linux_{arch}.tar.gz"
                records = [line.split() for line in checksums
                           if len(line.split()) == 2 and line.split()[1] == archive]
                if len(records) != 1 or not re.fullmatch(r"[a-f0-9]{64}", records[0][0]):
                    raise ValueError(f"Expected one valid upstream checksum for {archive}")
                new_pins[archive] = records[0][0]
        pins = {name: digest for name, digest in pins.items()
                if not name.startswith(scanner + "_")}
        pins.update(new_pins)
        action = re.sub(pattern, f"        {scanner.upper()}_VERSION: {version}",
                        action, flags=re.MULTILINE)
        changed = True
    if changed:
        checksum_path.write_text("".join(f"{digest}  {name}\n" for name, digest in pins.items()))
        write_pins(build_path, new_build)
        action_path.write_text(action)


def check_trivy_build(output_dir=None):
    action = (ACTION_DIR / "action.yml").read_text()
    versions = re.findall(r"^        TRIVY_VERSION: (0\.\d+\.\d+)$", action, re.MULTILINE)
    if len(versions) != 1:
        raise ValueError("Expected one trivy version declaration")
    build_path = ACTION_DIR / "trivy-build.txt"
    patch_digest = hashlib.sha256((ACTION_DIR / "trivy-vex.patch").read_bytes()).hexdigest()
    if read_pins(build_path).get("trivy-patch-sha256") != patch_digest:
        raise ValueError("trivy-build.txt does not pin the current Trivy patch")
    pins = dict(line.split()[::-1]
                for line in (ACTION_DIR / "scanner-checksums.txt").read_text().splitlines())
    with tempfile.TemporaryDirectory() as directory:
        for name, digest in trivy_binary_pins(versions[0], build_path, directory).items():
            if pins.get(name) != digest:
                raise ValueError(f"Rebuilt {name} does not match scanner-checksums.txt")
        if output_dir is not None:
            shutil.copytree(directory, output_dir, dirs_exist_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trivy_version", nargs="?")
    parser.add_argument("grype_version", nargs="?")
    parser.add_argument("--go-toolchain", help="Go toolchain for the patched Trivy build, e.g. go1.27.4")
    parser.add_argument("--trivy-release", help="Release that will publish new Trivy binaries; defaults to the next patch release")
    parser.add_argument("--check-trivy-build", action="store_true",
                        help="Rebuild the pinned Trivy and compare it with scanner-checksums.txt")
    parser.add_argument("--output-dir", type=Path, help="Keep verified binaries from --check-trivy-build for release or CI")
    args = parser.parse_args()
    if args.check_trivy_build:
        if args.trivy_version or args.grype_version or args.go_toolchain or args.trivy_release:
            parser.error("--check-trivy-build only accepts --output-dir")
        check_trivy_build(args.output_dir)
    elif args.output_dir is not None:
        parser.error("--output-dir requires --check-trivy-build")
    elif not (args.trivy_version and args.grype_version):
        parser.error("trivy_version and grype_version are required")
    else:
        update_scanners(args.trivy_version, args.grype_version, args.go_toolchain, args.trivy_release)
