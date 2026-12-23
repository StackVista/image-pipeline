#!/usr/bin/env bash
# Checks compressed release assets in DIR against scan-image/scanner-checksums.txt.
# PREFIX selects the pins to check (default trivy_); every selected pin must have an asset.
set -euo pipefail
dir="${1:?usage: check-assets.sh DIR [PREFIX]}"
prefix="${2:-trivy_}"
pins="$(dirname "${BASH_SOURCE[0]}")/../.github/actions/scan-image/scanner-checksums.txt"
count=0
while read -r digest name; do
  [[ "${name}" == "${prefix}"* ]] || continue
  printf '%s  -\n' "${digest}" > "${dir}/${name}.sha256"
  gzip -dc "${dir}/${name}.gz" | sha256sum --check --strict --status "${dir}/${name}.sha256" ||
    { echo "${name}.gz does not match its pin" >&2; exit 1; }
  rm "${dir}/${name}.sha256"
  count=$((count + 1))
done < "${pins}"
[ "${count}" -gt 0 ] || { echo "No ${prefix} pins found" >&2; exit 1; }
echo "${count} ${prefix} assets in ${dir} match their pins"
