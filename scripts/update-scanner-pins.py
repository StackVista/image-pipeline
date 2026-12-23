#!/usr/bin/env python3
"""Update scanner versions and their independently verified checksum pins."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ACTION_DIR = ROOT / ".github/actions/scan-image"
TRIVY_DIR = ROOT / "trivy"
EVALUATOR_DIR = ROOT / "evaluator"
EVALUATOR_BINARIES = ("image-pipeline-evaluate", "image-pipeline-grype-vex")
RELEASES = "https://github.com/StackVista/image-pipeline.git"


def download(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def build_trivy(version):
    """Builds the patched Trivy and returns its pins; build.sh reads the pins already written."""
    with tempfile.TemporaryDirectory() as output:
        subprocess.run([str(TRIVY_DIR / "build.sh"), output], check=True)
        return {f"trivy_{version}_linux_{arch}":
                hashlib.sha256((Path(output) / f"trivy_{version}_linux_{arch}").read_bytes()).hexdigest()
                for arch in ("amd64", "arm64")}


def build_evaluator():
    """Builds the evaluator binaries and returns their pins; build.sh reads the release already written."""
    with tempfile.TemporaryDirectory() as output:
        subprocess.run([str(EVALUATOR_DIR / "build.sh"), output], check=True)
        return {f"{name}_linux_{arch}": hashlib.sha256((Path(output) / f"{name}_linux_{arch}").read_bytes()).hexdigest()
                for name in EVALUATOR_BINARIES for arch in ("amd64", "arm64")}


def next_release(current):
    """Keeps an unpublished pin, which the next release from main publishes; otherwise the next patch."""
    tags = subprocess.run(["git", "ls-remote", "--tags", "--refs", RELEASES, "v*"],
                          check=True, capture_output=True, text=True).stdout
    published = re.findall(r"refs/tags/(v\d+\.\d+\.\d+)$", tags, re.MULTILINE)
    if not published:
        raise ValueError("No image-pipeline releases found")
    if current not in published:
        return current
    major, minor, patch = max(tuple(map(int, tag[1:].split("."))) for tag in published)
    return f"v{major}.{minor}.{patch + 1}"


def declaration(action, name, value_pattern):
    pattern = rf"^        {name}: ({value_pattern})$"
    matches = re.findall(pattern, action, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"Expected one {name} declaration")
    return pattern, matches[0]


def update_scanners(trivy_version=None, grype_version=None, go_toolchain=None, trivy_release=None,
                    rebuild_trivy=False, dry_run=False, evaluator_release=None, rebuild_evaluator=False):
    action_path = ACTION_DIR / "action.yml"
    checksum_path = ACTION_DIR / "scanner-checksums.txt"
    toolchain_path = TRIVY_DIR / "go-toolchain"
    original = {path: path.read_text() for path in (action_path, checksum_path, toolchain_path)}
    action = original[action_path]
    pins = dict(line.split()[::-1] for line in original[checksum_path].splitlines())

    versions = {}
    for scanner, requested in (("trivy", trivy_version), ("grype", grype_version)):
        if requested is None:
            requested = declaration(action, f"{scanner.upper()}_VERSION", r"0\.\d+\.\d+")[1]
        version = requested.removeprefix("v")
        if not re.fullmatch(r"0\.\d+\.\d+", version):
            raise ValueError(f"Invalid {scanner} version: {requested}")
        versions[scanner] = version
    if go_toolchain is not None and not re.fullmatch(r"go1\.\d+\.\d+", go_toolchain):
        raise ValueError(f"Invalid Go toolchain: {go_toolchain}")
    if trivy_release is not None and not re.fullmatch(r"v\d+\.\d+\.\d+", trivy_release):
        raise ValueError(f"Invalid Trivy release: {trivy_release}")
    if evaluator_release is not None and not re.fullmatch(r"v\d+\.\d+\.\d+", evaluator_release):
        raise ValueError(f"Invalid evaluator release: {evaluator_release}")

    grype_pattern, current_grype = declaration(action, "GRYPE_VERSION", r"0\.\d+\.\d+")
    if current_grype != versions["grype"]:
        version = versions["grype"]
        release = f"https://github.com/anchore/grype/releases/download/v{version}"
        checksums = download(f"{release}/grype_{version}_checksums.txt").decode().splitlines()
        new_pins = {}
        for arch in ("amd64", "arm64"):
            archive = f"grype_{version}_linux_{arch}.tar.gz"
            records = [line.split() for line in checksums
                       if len(line.split()) == 2 and line.split()[1] == archive]
            if len(records) != 1 or not re.fullmatch(r"[a-f0-9]{64}", records[0][0]):
                raise ValueError(f"Expected one valid upstream checksum for {archive}")
            new_pins[archive] = records[0][0]
        pins = {name: digest for name, digest in pins.items() if not name.startswith("grype_")}
        pins.update(new_pins)
        action = re.sub(grype_pattern, f"        GRYPE_VERSION: {version}", action, flags=re.MULTILINE)

    trivy_pattern, current_trivy = declaration(action, "TRIVY_VERSION", r"0\.\d+\.\d+")
    release_pattern, current_release = declaration(action, "TRIVY_RELEASE", r"v\d+\.\d+\.\d+")
    toolchain = go_toolchain or original[toolchain_path].strip()
    trivy_changed = (rebuild_trivy or current_trivy != versions["trivy"]
                     or toolchain != original[toolchain_path].strip())
    if trivy_changed and dry_run:
        print(f"Would rebuild patched Trivy {versions['trivy']} with {toolchain}")
        trivy_changed = False
    if trivy_changed:
        action = re.sub(trivy_pattern, f"        TRIVY_VERSION: {versions['trivy']}", action, flags=re.MULTILINE)
        action = re.sub(release_pattern, f"        TRIVY_RELEASE: {trivy_release or next_release(current_release)}",
                        action, flags=re.MULTILINE)

    evaluator_pattern, current_evaluator = declaration(action, "EVALUATOR_RELEASE", r"v\d+\.\d+\.\d+")
    evaluator_changed = rebuild_evaluator or toolchain != original[toolchain_path].strip()
    if evaluator_changed and dry_run:
        print(f"Would rebuild the evaluator with {toolchain}")
        evaluator_changed = False

    if action == original[action_path] and not trivy_changed and not evaluator_changed:
        return
    try:
        action_path.write_text(action)
        if trivy_changed or evaluator_changed:
            toolchain_path.write_text(toolchain + "\n")
        if trivy_changed:
            pins = {name: digest for name, digest in pins.items() if not name.startswith("trivy_")}
            pins.update(build_trivy(versions["trivy"]))
        if evaluator_changed:
            # The release is embedded, so rebuild under the current one first: unchanged pins need no new release.
            evaluator_pins = build_evaluator()
            if evaluator_release or any(pins.get(name) != digest for name, digest in evaluator_pins.items()):
                release = evaluator_release or next_release(current_evaluator)
                if release != current_evaluator:
                    action = re.sub(evaluator_pattern, f"        EVALUATOR_RELEASE: {release}", action, flags=re.MULTILINE)
                    action_path.write_text(action)
                    evaluator_pins = build_evaluator()
            pins = {name: digest for name, digest in pins.items() if not name.startswith(EVALUATOR_BINARIES)}
            pins.update(evaluator_pins)
        checksum_path.write_text("".join(f"{digest}  {name}\n" for name, digest in pins.items()))
    except BaseException:
        for path, content in original.items():
            path.write_text(content)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trivy_version", nargs="?", help="Default: the current version")
    parser.add_argument("grype_version", nargs="?", help="Default: the current version")
    parser.add_argument("--go-toolchain", help="Go toolchain for the patched Trivy build, e.g. go1.27.4")
    parser.add_argument("--trivy-release", help="Release that will publish the Trivy build (default: next patch)")
    parser.add_argument("--rebuild-trivy", action="store_true", help="Rebuild after changing trivy/patches")
    parser.add_argument("--evaluator-release", help="Release that will publish the evaluator build (default: next patch)")
    parser.add_argument("--rebuild-evaluator", action="store_true", help="Rebuild after changing evaluator/")
    args = parser.parse_args()
    update_scanners(args.trivy_version, args.grype_version, args.go_toolchain, args.trivy_release,
                    args.rebuild_trivy, os.environ.get("DRY_RUN") == "true", args.evaluator_release,
                    args.rebuild_evaluator)
