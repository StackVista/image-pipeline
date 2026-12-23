# scan-image

Composite action: scan a container image with Trivy + Grype, evaluate
findings against per-consumer exception policy, emit SARIF, gate the
build.

Reference by **commit SHA** rather than tag or branch — tags are
mutable, SHAs aren't.

Input/output reference: [`action.yml`](./action.yml).

## What it does

1. Installs the evaluator and Grype VEX adapter published on the
   image-pipeline release named by `EVALUATOR_RELEASE`, verified against
   `scanner-checksums.txt`. The action ref pins both binaries.
2. Downloads the configured VEX repositories and prepares their indexed
   documents for Grype.
3. Runs **Trivy** secrets scan with bounded retries (no exception path —
   secrets fail closed).
4. Runs **Trivy** vuln scan with bounded retries, with `--vex repo`
   sourcing from `../../../vex/repository.yaml`.
5. Optionally runs **Grype** with `--only-fixed` and the indexed OpenVEX
   documents plus local conversions of indexed CSAF documents. Grype
   omits findings without an available fix.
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

Grype reads images that are not in the local Docker daemon straight from
the registry. Its Docker source would pull, save and unpack each image,
which exhausts runner disk for large images. Images already in the daemon,
such as locally built or imported ones, still use the Docker source.

Otherwise this intentionally avoids forcing Trivy or Grype through Docker's local image
source. Docker can successfully pull image formats that a scanner's local
Docker extractor may still fail to analyze, so the retry is applied to the
previously working scanner path instead.

## Scanner binary caches

Trivy binaries and Grype release archives use cache keys based on version,
operating system, and architecture. Keys have no time-based rotation.
GitHub may still evict caches under its retention and storage policies.
The action reuses downloads already present in the job.

Every use verifies the Trivy binary or Grype archive against
`scanner-checksums.txt` from the pinned action revision before execution.
Cached checksum files are not trusted. Trivy restores stay outside `PATH`;
only a verified binary is copied into the scan's executable directory.
Grype also checks the installed version. A checksum failure stops the action.
Cache misses retain the existing download sources.

Update `scanner-checksums.txt` when changing either scanner version.
Trivy entries hash the patched binaries built reproducibly by
[`trivy/build.sh`](../../../trivy/build.sh) and published on the
image-pipeline release named by `TRIVY_RELEASE`. Evaluator entries hash
the binaries built reproducibly by
[`evaluator/build.sh`](../../../evaluator/build.sh) and published on the
release named by `EVALUATOR_RELEASE`. Grype entries use the upstream archive
checksums.
Both Linux architectures must have entries.
Updatecli uses `scripts/update-scanner-pins.py` to update versions and checksums
together in a reviewed PR. Failed downloads, builds or verification leave the files unchanged.

GitHub scopes caches to each consumer repository. Only default-branch runs
outside pull-request events save binary caches. PRs restore accessible caches
without creating or updating them. If the default branch has not populated a
version's cache, PRs download binaries from the existing sources.
The evaluator is downloaded in every job and not cached through GitHub Actions.

By default, vulnerability and Java databases keep the scanners' normal
download, update and validation behavior. Grype application update checks
remain disabled because its version is pinned.

## Shared scanner databases

Workflows that scan many images in parallel can download the Trivy, Trivy
Java and Grype databases once instead of in every job. Run the action once with
`prepare-databases: "true"` and a `database-cache-key`, then pass the same key
to each scan. The action appends the run ID and attempt, because a cache entry
can't be updated and a key reused across runs would restore an outdated
database:

```yaml
jobs:
  databases:
    steps:
      - uses: StackVista/image-pipeline/.github/actions/scan-image@<sha> # <tag>
        with:
          prepare-databases: "true"
          database-cache-key: scanner-db
  scan:
    needs: databases
    steps:
      - uses: StackVista/image-pipeline/.github/actions/scan-image@<sha> # <tag>
        with:
          image: ${{ matrix.image }}
          database-cache-key: scanner-db
```

Prepare mode installs the scanners, downloads the databases with bounded
retries and saves them; it scans nothing and produces no decision. On a cache
hit, scans skip database updates, so every image in the run uses the same
database build. On a miss, the action warns and the scanners download as
usual. Grype still rejects a database older than its maximum allowed age.

Prepare with the same `with-grype` value as the scans: a Grype scan fails when
the restored databases have no Grype database. Each run leaves a cache entry of
about 1 GB, so delete it once the scans finish, for example with
`gh cache delete` on the prepare step's `database-cache-key` output from a job
with `actions: write`.

## VEX formats

Trivy reads the original hubs with `--vex repo`. Its patches match CSAF
advisory IDs such as `SUSE-SU-*`, connect OS packages to the image for VEX
scoping, and consult a lower-precedence hub when a higher one has a document
for the image but no statement for the finding. See [`trivy/`](../../../trivy/README.md).

Grype's tested CSAF parsers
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
CVE/GHSA/GO identifiers, group-scoped justifications and impacts, and affected
remediation text with its latest date.

For documents indexed under the scanned image's name, `SUSE-SU-*` identifiers
are resolved to CVEs from SUSE's published CSAF advisories and kept as statement
aliases, because Grype reports the CVE. Unresolvable advisories are skipped with
a warning. RPM subcomponents in Trivy's `pkg:rpm/suse` namespace also get a
`pkg:rpm/sles` alias, the namespace Grype uses for SLE images.

Conversion omits other advisory identifiers, CVSS rescoring, assessment dates,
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
