# Patched Trivy

`scan-image` runs Trivy built from the upstream module with the patches in
`patches/`, applied in order:

| Patch | Source | Effect |
|---|---|---|
| `01-csaf-vex-ids.patch` | Rancher [`image-scanning`](https://github.com/rancher/image-scanning/tree/main/patch) `csaf-vex.patch`, rebased | Matches CSAF vulnerability `ids` such as `SUSE-SU-*`, not only `cve` |
| `02-sbom-os-packages.patch` | Rancher `sbom.patch` | Links OS packages to the image so image-scoped VEX statements reach them |
| `03-vex-repo-fallthrough.patch` | This repository | Consults the next VEX hub when a higher-precedence hub has a document for the image but no statement for the finding |

Rancher's `openvex.patch` is not applied: it disables package-level OpenVEX
statements, which StackVista's hub uses.

`build.sh` builds linux/amd64 and linux/arm64 binaries reproducibly from the
`TRIVY_VERSION` in `scan-image/action.yml` and the toolchain in `go-toolchain`.
Their hashes are pinned in `scan-image/scanner-checksums.txt`. Action CI and the
release workflow rebuild and compare against those pins. Releases attach the
binaries, and `scan-image` downloads them from the release named by
`TRIVY_RELEASE`.

After changing a patch, the version or the toolchain, run
`python3 scripts/update-scanner-pins.py --rebuild-trivy <trivy> <grype>` to
refresh the pins. It sets `TRIVY_RELEASE` to the next patch release, which must
be published before consumers adopt the change.
