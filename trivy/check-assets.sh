#!/usr/bin/env bash
# Checks compressed Trivy release assets in DIR against scan-image/scanner-checksums.txt.
set -euo pipefail
dir="${1:?usage: check-assets.sh DIR}"
pins="$(dirname "${BASH_SOURCE[0]}")/../.github/actions/scan-image/scanner-checksums.txt"
count=0
while read -r digest name; do
  [[ "${name}" == trivy_* ]] || continue
  printf '%s  -\n' "${digest}" > "${dir}/${name}.sha256"
  gzip -dc "${dir}/${name}.gz" | sha256sum --check --strict --status "${dir}/${name}.sha256" ||
    { echo "${name}.gz does not match its pin" >&2; exit 1; }
  rm "${dir}/${name}.sha256"
  count=$((count + 1))
done < "${pins}"
[ "${count}" -eq 2 ] || { echo "Expected two Trivy pins, found ${count}" >&2; exit 1; }
echo "Trivy assets in ${dir} match their pins"
