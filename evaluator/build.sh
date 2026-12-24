#!/usr/bin/env bash
# Reproducibly builds the evaluator and Grype VEX adapter for linux/amd64 and linux/arm64 into OUTPUT_DIR.
# The embedded version is EVALUATOR_RELEASE from scan-image/action.yml; the Go toolchain comes from trivy/go-toolchain.
set -euo pipefail

output_dir="${1:?usage: build.sh OUTPUT_DIR}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
action="${here}/../.github/actions/scan-image/action.yml"

release="$(awk '$1 == "EVALUATOR_RELEASE:" && $2 ~ /^v/ { print $2; count++ } END { if (count != 1) exit 1 }' "${action}")" ||
  { echo "Expected one EVALUATOR_RELEASE in ${action}" >&2; exit 1; }
toolchain="$(tr -d '[:space:]' < "${here}/../trivy/go-toolchain")"
[[ "${release}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid evaluator release ${release}" >&2; exit 1; }
[[ "${toolchain}" =~ ^go1\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid Go toolchain ${toolchain}" >&2; exit 1; }

# Resolve through version-manager shims, which do not work in the clean environment below.
go_bin="$(go env GOROOT)/bin/go" || { echo "Go is required to build the evaluator" >&2; exit 1; }
work="$(mktemp -d)"
trap 'chmod -R u+w "${work}" 2>/dev/null || true; rm -rf "${work}"' EXIT

# A clean environment and private caches keep host Go settings out of the reproducible build.
run_go() {
  env -i PATH="$(dirname "${go_bin}"):/usr/bin:/bin" HOME="${work}/home" TMPDIR="${work}" \
    GOENV=off GOTOOLCHAIN="${toolchain}" GOPATH="${work}/gopath" GOCACHE="${work}/gocache" \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOFLAGS=-mod=readonly GOWORK=off \
    CGO_ENABLED=0 GOOS=linux "$@"
}

mkdir -p "${output_dir}"
output_dir="$(cd "${output_dir}" && pwd)"
for arch in amd64 arm64; do
  for binary in image-pipeline-evaluate:. image-pipeline-grype-vex:./cmd/grype-vex; do
    (cd "${here}" && run_go GOARCH="${arch}" "${go_bin}" build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=${release}" \
      -o "${output_dir}/${binary%%:*}_linux_${arch}" "${binary#*:}")
  done
done
