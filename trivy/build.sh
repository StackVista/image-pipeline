#!/usr/bin/env bash
# Reproducibly builds patched Trivy linux/amd64 and linux/arm64 binaries into OUTPUT_DIR.
# The Trivy version comes from scan-image/action.yml and the Go toolchain from trivy/go-toolchain.
# TRIVY_BUILD_TEST=true also runs Trivy's VEX tests and patches_test.go against the patched source.
set -euo pipefail

output_dir="${1:?usage: build.sh OUTPUT_DIR}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
action="${here}/../.github/actions/scan-image/action.yml"

version="$(awk '$1 == "TRIVY_VERSION:" && $2 ~ /^[0-9]/ { print $2; count++ } END { if (count != 1) exit 1 }' "${action}")" ||
  { echo "Expected one TRIVY_VERSION in ${action}" >&2; exit 1; }
toolchain="$(tr -d '[:space:]' < "${here}/go-toolchain")"
[[ "${version}" =~ ^0\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid Trivy version ${version}" >&2; exit 1; }
[[ "${toolchain}" =~ ^go1\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid Go toolchain ${toolchain}" >&2; exit 1; }

# Resolve through version-manager shims, which do not work in the clean environment below.
go_bin="$(go env GOROOT)/bin/go" || { echo "Go is required to build Trivy" >&2; exit 1; }
work="$(mktemp -d)"
trap 'chmod -R u+w "${work}" 2>/dev/null || true; rm -rf "${work}"' EXIT

# A clean environment and private caches keep host Go settings out of the reproducible build.
run_go() {
  env -i PATH="$(dirname "${go_bin}"):/usr/bin:/bin" HOME="${work}/home" TMPDIR="${work}" \
    GOENV=off GOTOOLCHAIN="${toolchain}" GOPATH="${work}/gopath" GOCACHE="${work}/gocache" \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOFLAGS=-mod=readonly GOWORK=off \
    CGO_ENABLED=0 GOOS=linux "$@"
}

# The module proxy download is verified against the Go checksum database.
source_dir="$(cd "${work}" && run_go "${go_bin}" mod download -json "github.com/aquasecurity/trivy@v${version}" | jq -er '.Dir')"
src="${work}/src"
cp -R "${source_dir}/." "${src}"
chmod -R u+w "${src}"
for patch in "${here}"/patches/*.patch; do
  GIT_CEILING_DIRECTORIES="${work}" git -C "${src}" apply "${patch}"
done

if [ "${TRIVY_BUILD_TEST:-false}" = "true" ]; then
  cp "${here}/patches_test.go" "${src}/pkg/vex/stackvista_patches_test.go"
  # The SBOM patch intentionally links OS packages that this upstream test expects to stay unreachable.
  (cd "${src}" && run_go GOARCH="$(run_go "${go_bin}" env GOHOSTARCH)" "${go_bin}" test ./pkg/vex/... \
    -skip 'TestFilter/infinity_loop_for_OS_packages')
fi

mkdir -p "${output_dir}"
output_dir="$(cd "${output_dir}" && pwd)"
for arch in amd64 arm64; do
  (cd "${src}" && run_go GOARCH="${arch}" "${go_bin}" build -trimpath -buildvcs=false \
    -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${version}" \
    -o "${output_dir}/trivy_${version}_linux_${arch}" ./cmd/trivy)
done
