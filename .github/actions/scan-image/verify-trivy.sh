#!/usr/bin/env bash
set -euo pipefail
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) arch=amd64 ;;
  Linux/aarch64) arch=arm64 ;;
  *) echo "::error::Unsupported Trivy installation platform"; exit 1 ;;
esac
binary="${TRIVY_BINARY:-${TRIVY_INSTALL_CACHE}/trivy}"
asset="trivy_${TRIVY_VERSION}_linux_${arch}"
checksum="$(awk -v name="${asset}" \
  '$2 == name { print $1; count++ } END { if (count != 1) exit 1 }' \
  "${ACTION_PATH}/scanner-checksums.txt")"
[[ "${checksum}" =~ ^[a-f0-9]{64}$ ]] || { echo "::error::Invalid Trivy checksum"; exit 1; }
download_dir=""
trap 'if [ -n "${download_dir}" ]; then rm -rf -- "${download_dir}"; fi' EXIT
if [ -z "${TRIVY_BINARY:-}" ] && [ ! -s "${binary}" ]; then
  release="$(awk '$1 == "trivy-release" && NF == 2 { print $2; count++ } END { if (count != 1) exit 1 }' \
    "${ACTION_PATH}/trivy-build.txt")" || { echo "::error::Expected one trivy-release pin"; exit 1; }
  [[ "${release}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::Invalid Trivy release tag"; exit 1; }
  download_dir="$(mktemp -d "${RUNNER_TEMP}/trivy-download.XXXXXX")"
  binary="${download_dir}/trivy"
  curl --fail --silent --show-error --location \
    --retry 3 --retry-all-errors --connect-timeout 10 --max-time 180 \
    "https://github.com/StackVista/image-pipeline/releases/download/${release}/${asset}" --output "${binary}"
  test -s "${binary}"
fi
printf '%s  %s\n' "${checksum}" "${binary}" | sha256sum --check --strict
verified_dir="$(mktemp -d "${RUNNER_TEMP}/trivy-verified.XXXXXX")"
install -m 0755 "${binary}" "${verified_dir}/trivy"
mkdir -p "${TRIVY_INSTALL_CACHE}"
cp "${verified_dir}/trivy" "${TRIVY_INSTALL_CACHE}/trivy"
echo "${verified_dir}" >> "$GITHUB_PATH"
echo "binary-path=${verified_dir}/trivy" >> "$GITHUB_OUTPUT"
