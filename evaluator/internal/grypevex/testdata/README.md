# SUSE advisory regression

`suse-advisory.csaf.json` retains the image, component, relationship and assessment
for `SUSE-SU-2026:5493-1` from [Rancher's Hadoop document](https://github.com/rancher/vexhub/blob/3a118cc621eebec9e5c9826889a992a108495661/pkg/oci/quay.io/stackstate/hadoop/scan.vex.json).
The matching Trivy and Grype fixtures retain the relevant package identities,
vendor references and findings from [CVE Reporter's scan](https://github.com/StackVista/cve-reporter/actions/runs/46880488203).
Unrelated metadata and findings are omitted.

`suse-su-2026-5493-1.json` retains the advisory identity and structured CVE from
[SUSE's CSAF advisory](https://ftp.suse.com/pub/projects/security/csaf/2026/suse-su-2026_5493-1.json).
The preparation test uses it without scanner reports.
