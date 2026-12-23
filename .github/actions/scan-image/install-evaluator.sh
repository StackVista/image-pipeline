#!/usr/bin/env bash
# Installs the evaluator and Grype VEX adapter published on the EVALUATOR_RELEASE image-pipeline release (see evaluator/build.sh).
# CI places unpublished candidates in EVALUATOR_CANDIDATE_DIR; they are verified like downloads.
set -euo pipefail
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) arch=amd64 ;;
  Linux/aarch64) arch=arm64 ;;
  *) echo "::error::Unsupported evaluator installation platform"; exit 1 ;;
esac
download_dir="$(mktemp -d "${RUNNER_TEMP}/evaluator-download.XXXXXX")"
trap 'rm -rf -- "${download_dir}"' EXIT
verified_dir="$(mktemp -d "${RUNNER_TEMP}/evaluator-verified.XXXXXX")"
for name in image-pipeline-evaluate image-pipeline-grype-vex; do
  asset="${name}_linux_${arch}"
  checksum="$(awk -v name="${asset}" \
    '$2 == name { print $1; count++ } END { if (count != 1) exit 1 }' \
    "${ACTION_PATH}/scanner-checksums.txt")"
  binary="${EVALUATOR_CANDIDATE_DIR}/${name}"
  if [ ! -s "${binary}" ]; then
    binary="${download_dir}/${name}"
    curl --fail --silent --show-error --location \
      --retry 3 --retry-all-errors --connect-timeout 10 --max-time 180 \
      "https://github.com/StackVista/image-pipeline/releases/download/${EVALUATOR_RELEASE}/${asset}.gz" \
      --output "${binary}.gz"
    # Bounded so a malformed archive cannot fill the disk before the checksum check.
    gzip -dc "${binary}.gz" | head -c 134217728 > "${binary}"
  fi
  install -m 0755 "${binary}" "${verified_dir}/${name}"
  printf '%s  %s\n' "${checksum}" "${verified_dir}/${name}" | sha256sum --check --strict
done
echo "${verified_dir}" >> "$GITHUB_PATH"
