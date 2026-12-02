# scan-image

Composite action: scan a container image with Trivy + Grype, evaluate
findings against per-consumer exception policy, emit SARIF, gate the
build.

Reference by **commit SHA** rather than tag or branch — tags are
mutable, SHAs aren't.

Input/output reference: [`action.yml`](./action.yml).

## What it does

1. Builds and installs the evaluator and Grype VEX adapter from this
   repo. The action ref pins both binaries.
2. Downloads the configured VEX repositories and prepares their indexed
   documents for scanner compatibility.
3. Runs **Trivy** secrets scan with bounded retries (no exception path —
   secrets fail closed).
4. Runs **Trivy** vuln scan with bounded retries, with `--vex repo`
   sourcing from `../../../vex/repository.yaml`.
5. Optionally runs **Grype** with `--only-fixed` and applies prepared VEX
   through an independent Grype-only check.
   SUSE advisory CVE aliases come from SUSE CSAF advisories before scanning.
   Grype omits findings without an available fix.
6. Runs the evaluator against the merged findings + the consumer's
   exception files; emits SARIF.
7. Uploads SARIF to GHAS Code Scanning (best-effort; failure does
   not mask the gate).
8. Exits non-zero if any finding is unmanaged or has an expired
   exception.

## Scanner Retries

The action leaves scanner image-source behavior at the scanner defaults. Trivy
commands are retried up to three times with a short delay to absorb transient
registry or layer-read failures such as `unexpected EOF`.

This intentionally avoids forcing Trivy or Grype through Docker's local image
source. Docker can successfully pull image formats that a scanner's local
Docker extractor may still fail to analyze, so the retry is applied to the
previously working scanner path instead.

## Scanner binary caches

Trivy cache keys include the verified binary SHA-256, operating system and
architecture. Grype archive keys include its version and platform. Keys have
no time-based rotation. Every use verifies the binary or archive against
`scanner-checksums.txt` from the pinned action before exposing it on `PATH`.
Cached checksum files are not trusted. Grype also checks the installed version.

On a cache miss, [`setup-trivy`](../setup-trivy/action.yml) downloads the patched
Linux binary from the image-pipeline release pinned in `trivy-build.txt`.
Missing assets, download failures and checksum mismatches fail without a source
build fallback. Consumers need no preparation job or workflow artifact.
Grype cache misses download its verified upstream archive.

Updatecli uses `scripts/update-scanner-pins.py` to update scanner versions and
checksums together. Trivy updates test the patched source and rebuild both
architectures. Patch or toolchain changes also require new pins; Updatecli
tracks stable Go toolchain releases. `--check-trivy-build` verifies that the
current build reproduces. `--output-dir` retains the verified binaries for the
release workflow and producer CI. New scanner pins target the next image-pipeline
patch release by default; `--trivy-release` selects another stable release tag.
Publish that release before consumers adopt the updated action.
Failed builds or downloads leave the pin files unchanged.

Only image-pipeline builds Trivy from source. `build-trivy.sh` uses the pinned
module sum, toolchain and patch hash with fresh private caches and the Go checksum
database. The release workflow rebuilds both architectures, checks their pinned
hashes, and attaches the binaries and build inputs to the GitHub Release.
It rejects future pins and unavailable older pins before publishing, then
downloads both published binaries and verifies their hashes.
Producer smoke tests use the same checked binaries before publication through
`TRIVY_BINARY`, which must match the action's checksum even when a cache exists.

GitHub scopes caches to each consumer repository. Only default-branch runs
outside pull-request events save binary caches. PRs restore accessible caches
without creating or updating them. If the default branch has not populated a
version's cache, PRs download the release binaries on cache misses.
Only scanner binaries are cached through GitHub Actions. Vulnerability and
Java databases retain the scanners' normal download, update, and validation
behavior. Grype application update checks remain disabled because its version
is pinned.

## VEX formats

Trivy reads the original hubs with `--vex repo`. Grype's tested CSAF parsers
do not apply Rancher's image/component relationships, and mixed formats can
fail depending on input order. Its adapter reads each enabled hub's `index.json`,
passes through OpenVEX, and converts CSAF to local OpenVEX with image products
and package subcomponents. Published reports remain unchanged; standalone
`reports/` exports are unused.

All indexed documents are considered, regardless of the scanned image.
Rancher's `skip_invalid_documents: true` skips rejected documents with a
filename/reason warning; their suppressions are unavailable to Grype.
Internal StackVista documents remain strict. Download/index failures, missing
files, unsafe paths, output errors, or a hub with no usable documents fail in
either mode.

Conversion rejects nested relationships, relationship identification helpers,
unrepresentable extra identifiers, conflicting statuses, and affected
assessments without remediation. Supported mappings retain PURL scopes,
all vulnerability identifiers, group-scoped justifications and impacts, and affected
remediation text with its latest date.

The pinned Trivy binary carries Rancher's CSAF identifier matching fix.
Trivy matches both `cve` and `ids[].text` inside the original CSAF documents,
case-insensitively. It also preserves image reachability for OS packages in
dependency cycles and continues to Rancher when the higher-priority OpenVEX
hub has no statement for that finding. It writes native suppression evidence with
`--show-suppressed` in `reports/trivy.json`.

Grype preparation fetches the relevant SUSE CSAF security advisories from
`ftp.suse.com`, verifies the published SHA-256 and advisory identity, and adds
the structured CVE identifiers as aliases to the existing OpenVEX statements.
The statement keeps its status, timestamp, image scope and package constraints.
`reports/suse-advisories/` retains the original advisories, their URLs and hashes,
and the enriched VEX inputs. A missing or invalid SUSE alias mapping warns and
disables Grype VEX suppression for that scan. The original findings remain
visible, avoiding an unknown advisory conflict while keeping scan results
available. Other VEX preparation errors still fail the action.

Grype runs without native VEX because its pinned matcher can select an older
assessment over a newer one. An independent pass reads only Grype's JSON and
the prepared VEX. It enforces the image and package PURLs, including versions,
qualifiers and subpaths, and treats the SUSE `suse` and Grype `sles` RPM namespace
spellings as equivalent. Docker Hub repository spellings normalize to
`index.docker.io`. Explicit package-wide and image-wide assessments retain
their published scope.

Repository order follows `vex/repository.yaml`, matching Trivy. The first hub
with a matching statement decides, including `affected`. Within that hub, the
latest matching assessment wins. At equal timestamps, a non-suppressing
assessment wins. The document metadata records each source's hub and rank.
Package products with required
subcomponents need relationships absent from Grype's report, so matching
findings stay visible and the evidence counts these unsupported scopes.

`reports/grype-unfiltered.json` retains Grype's original report. The pass writes
`reports/grype.json` for evaluation and `reports/grype-vex-applied.json` with
every removed finding and its VEX statement/source. Trivy's report stays as
written by Trivy. Grype never reads Trivy's findings. When Grype is disabled,
its preparation, advisory downloads and filtering are skipped.

Conversion omits CVSS rescoring, assessment dates,
revision history, and other metadata. See the
[input/expected-output examples](../../../evaluator/internal/grypevex/testdata/conversion/README.md)
for details.

## Skipping upstream binaries

Use the `skip-files` input to exclude specific in-image paths from the
vulnerability scanners when a binary is shipped from upstream and we don't
maintain a per-CVE audit trail for it (e.g. statically-linked Go binaries
like `sops` or `terraform`). Paths are passed to Trivy as `--skip-files`
and to Grype as `--exclude`. The Trivy **secrets** scan deliberately
ignores this list — secret coverage stays comprehensive across every file.

## Exception files

Consumer repos write YAML files matching
[`../../../schemas/exception.schema.json`](../../../schemas/exception.schema.json)
and pass the containing directory via `exceptions-path`. Each file
explicitly accepts a `(image, CVE)` pair with a reason, owner, and
expiry. Expired exceptions surface as live findings rather than
silently passing.

## Implementation

The evaluator binary (`image-pipeline-evaluate`) is the policy engine
behind the gate. See [`../../../evaluator/README.md`](../../../evaluator/README.md)
for its CLI, SARIF output format, and how to add new scanner adapters.

The repository's `Action unit tests` workflow also runs the full composite
action on every relevant PR. It scans a locally built clean image, a
digest-pinned vulnerable BCI image, and a digest-pinned published SUSE
Observability image. The published-image canary runs in `inform` mode: it is
there to catch scanner compatibility regressions against real consumer image
formats, not to make the unit workflow depend on today's CVE surface.
