#!/usr/bin/env bash
# Builds the patched Trivy from its checksum-database-verified module source.
# The result is untrusted until verify-trivy.sh matches it against scanner-checksums.txt.
set -euo pipefail

: "${TRIVY_VERSION:?}" "${ACTION_PATH:?}" "${RUNNER_TEMP:?}"
if [[ ! "${TRIVY_VERSION}" =~ ^0\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::Invalid Trivy version"
  exit 1
fi

goarch="${TRIVY_GOARCH:-}"
if [ -z "${goarch}" ]; then
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) goarch=amd64 ;;
    Linux/aarch64) goarch=arm64 ;;
    *) echo "::error::Unsupported Trivy installation platform"; exit 1 ;;
  esac
fi
case "${goarch}" in
  amd64 | arm64) ;;
  *) echo "::error::Unsupported Trivy build architecture"; exit 1 ;;
esac

pins="${TRIVY_BUILD_PINS:-${ACTION_PATH}/trivy-build.txt}"
patch="${ACTION_PATH}/trivy-vex.patch"
output="${TRIVY_BUILD_OUTPUT:-${RUNNER_TEMP}/image-pipeline-trivy-build/trivy}"

pin() {
  awk -v key="$1" '$1 == key && NF == 2 { print $2; count++ } END { if (count != 1) exit 1 }' "${pins}" || {
    echo "::error::Expected one '$1' entry in $(basename "${pins}")" >&2
    exit 1
  }
}
module_sum="$(pin trivy-module-sum)"
toolchain="$(pin go-toolchain)"
patch_sha256="$(pin trivy-patch-sha256)"
[[ "${module_sum}" =~ ^h1:[A-Za-z0-9+/]{43}=$ ]] || { echo "::error::Malformed Trivy module sum"; exit 1; }
[[ "${toolchain}" =~ ^go1\.[0-9]+\.[0-9]+$ ]] || { echo "::error::Malformed Go toolchain"; exit 1; }
printf '%s  %s\n' "${patch_sha256}" "${patch}" | sha256sum --check --strict --quiet

go_bin="$(command -v go)" || { echo "::error::Go is required to build Trivy"; exit 1; }
work="$(mktemp -d "${RUNNER_TEMP}/image-pipeline-trivy-build.XXXXXX")"
trap 'chmod -R u+w "${work}" 2>/dev/null || true; rm -rf "${work}"' EXIT
mkdir -p "${work}/home" "${work}/tmp"

run_arch="${goarch}"
# A private module cache forces a fresh, checksum-verified download and extraction.
run_go() {
  env -i \
    PATH="$(dirname "${go_bin}"):/usr/bin:/bin" HOME="${work}/home" TMPDIR="${work}/tmp" \
    GOENV=off GOTOOLCHAIN="${toolchain}" GOPATH="${work}/gopath" \
    GOMODCACHE="${work}/gopath/pkg/mod" GOCACHE="${work}/gocache" \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOFLAGS=-mod=readonly GOWORK=off \
    CGO_ENABLED=0 GOOS=linux GOARCH="${run_arch}" GOAMD64=v1 GOARM64=v8.0 GOFIPS140=off \
    "${go_bin}" "$@"
}

download="$(cd "${work}" && run_go mod download -json "github.com/aquasecurity/trivy@v${TRIVY_VERSION}")"
if [ "$(jq -r '.Error // empty' <<< "${download}")" != "" ]; then
  echo "::error::Trivy module download failed"
  exit 1
fi
if [ "$(jq -r '.Sum' <<< "${download}")" != "${module_sum}" ]; then
  echo "::error::Trivy module sum does not match trivy-build.txt"
  exit 1
fi
source_dir="$(jq -r '.Dir' <<< "${download}")"
case "${source_dir}" in
  "${work}/gopath/pkg/mod/"*) ;;
  *) echo "::error::Unexpected Trivy module location"; exit 1 ;;
esac

src="${work}/src"
cp -R "${source_dir}/." "${src}"
chmod -R u+w "${src}"
# Ceiling stops git apply from resolving paths against an enclosing repository.
GIT_CEILING_DIRECTORIES="${work}" git -C "${src}" apply --verbose "${patch}" >&2

if [ "${TRIVY_BUILD_TEST:-false}" = "true" ]; then
  run_arch="$(run_go env GOHOSTARCH)"
  (cd "${src}" && run_go test ./pkg/vex/... ./pkg/sbom/...) >&2
  run_arch="${goarch}"
fi

mkdir -p "$(dirname "${output}")"
(cd "${src}" && run_go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" \
  -o "${output}" ./cmd/trivy)
