#!/usr/bin/env bash
# CI only: before TRIVY_RELEASE is tagged, places the CI-built candidate where scan-image looks
# for a cached binary. scan-image still verifies it against scanner-checksums.txt.
# Once the tag exists, scan-image must download the published asset.
set -euo pipefail
candidate_dir="${1:?usage: seed-ci-candidate.sh CANDIDATE_DIR}"
action="$(dirname "${BASH_SOURCE[0]}")/../.github/actions/scan-image/action.yml"
version="$(awk '$1 == "TRIVY_VERSION:" && $2 ~ /^[0-9]/ { print $2 }' "${action}")"
release="$(awk '$1 == "TRIVY_RELEASE:" && $2 ~ /^v/ { print $2 }' "${action}")"
if git ls-remote --exit-code --tags "https://github.com/${GITHUB_REPOSITORY}.git" "refs/tags/${release}" > /dev/null; then
  echo "${release} is published; scan-image downloads its Trivy asset"
  exit 0
fi
case "${RUNNER_ARCH}" in
  X64) arch=amd64 ;;
  ARM64) arch=arm64 ;;
  *) echo "Unsupported runner architecture ${RUNNER_ARCH}" >&2; exit 1 ;;
esac
install -D -m 0755 "${candidate_dir}/trivy_${version}_linux_${arch}" \
  "${HOME}/.cache/image-pipeline/trivy/${release}/${version}/${RUNNER_OS}-${RUNNER_ARCH}/trivy"
echo "Seeded unpublished ${release} with the CI-built candidate"
