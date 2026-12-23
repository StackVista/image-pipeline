#!/usr/bin/env bash
# CI only: before TRIVY_RELEASE or EVALUATOR_RELEASE is tagged, places the CI-built candidates where
# scan-image looks for cached binaries. scan-image still verifies them against scanner-checksums.txt.
# Once a tag exists, scan-image must download its published assets.
set -euo pipefail
candidate_dir="${1:?usage: seed-ci-candidate.sh CANDIDATE_DIR}"
action="$(dirname "${BASH_SOURCE[0]}")/../.github/actions/scan-image/action.yml"
version="$(awk '$1 == "TRIVY_VERSION:" && $2 ~ /^[0-9]/ { print $2 }' "${action}")"
case "${RUNNER_ARCH}" in
  X64) arch=amd64 ;;
  ARM64) arch=arm64 ;;
  *) echo "Unsupported runner architecture ${RUNNER_ARCH}" >&2; exit 1 ;;
esac
published() {
  git ls-remote --exit-code --tags "https://github.com/${GITHUB_REPOSITORY}.git" "refs/tags/$1" > /dev/null
}

release="$(awk '$1 == "TRIVY_RELEASE:" && $2 ~ /^v/ { print $2 }' "${action}")"
if published "${release}"; then
  echo "${release} is published; scan-image downloads its Trivy asset"
else
  install -D -m 0755 "${candidate_dir}/trivy_${version}_linux_${arch}" \
    "${HOME}/.cache/image-pipeline/trivy/${release}/${version}/${RUNNER_OS}-${RUNNER_ARCH}/trivy"
  echo "Seeded unpublished ${release} with the CI-built Trivy candidate"
fi

release="$(awk '$1 == "EVALUATOR_RELEASE:" && $2 ~ /^v/ { print $2 }' "${action}")"
if published "${release}"; then
  echo "${release} is published; scan-image downloads its evaluator assets"
else
  for name in image-pipeline-evaluate image-pipeline-grype-vex; do
    install -D -m 0755 "${candidate_dir}/${name}_linux_${arch}" \
      "${HOME}/.cache/image-pipeline/evaluator/${release}/${RUNNER_OS}-${RUNNER_ARCH}/${name}"
  done
  echo "Seeded unpublished ${release} with the CI-built evaluator candidate"
fi
