#!/usr/bin/env bash
# Installs the patched Trivy published on the TRIVY_RELEASE image-pipeline release (see trivy/).
set -euo pipefail
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) arch=amd64 ;;
  Linux/aarch64) arch=arm64 ;;
  *) echo "::error::Unsupported Trivy installation platform"; exit 1 ;;
esac
asset="trivy_${TRIVY_VERSION}_linux_${arch}"
checksum="$(awk -v name="${asset}" \
  '$2 == name { print $1; count++ } END { if (count != 1) exit 1 }' \
  "${ACTION_PATH}/scanner-checksums.txt")"
binary="${TRIVY_INSTALL_CACHE}/trivy"
download_dir="$(mktemp -d "${RUNNER_TEMP}/trivy-download.XXXXXX")"
trap 'rm -rf -- "${download_dir}"' EXIT
if [ ! -s "${binary}" ]; then
  binary="${download_dir}/trivy"
  curl --fail --silent --show-error --location \
    --retry 3 --retry-all-errors --connect-timeout 10 --max-time 180 \
    "https://github.com/StackVista/image-pipeline/releases/download/${TRIVY_RELEASE}/${asset}.gz" \
    --output "${binary}.gz"
  # Bounded so a malformed archive cannot fill the disk before the checksum check.
  gzip -dc "${binary}.gz" | head -c 536870912 > "${binary}"
fi
printf '%s  %s\n' "${checksum}" "${binary}" | sha256sum --check --strict
verified_dir="$(mktemp -d "${RUNNER_TEMP}/trivy-verified.XXXXXX")"
install -m 0755 "${binary}" "${verified_dir}/trivy"
mkdir -p "${TRIVY_INSTALL_CACHE}"
cp "${verified_dir}/trivy" "${TRIVY_INSTALL_CACHE}/trivy"
echo "${verified_dir}" >> "$GITHUB_PATH"
