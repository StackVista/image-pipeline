package grypevex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestApplyRancherSUSEAdvisory(t *testing.T) {
	root := t.TempDir()
	source, err := os.ReadFile("testdata/suse-advisory.csaf.json")
	require.NoError(t, err)
	document, err := Convert(source)
	require.NoError(t, err)
	write(t, filepath.Join(root, "vex.json"), document)
	write(t, filepath.Join(root, "documents.txt"), []byte(filepath.Join(root, "vex.json")+"\n"))
	for _, scanner := range []string{"trivy", "grype"} {
		data, err := os.ReadFile("testdata/suse-advisory." + scanner + ".json")
		require.NoError(t, err)
		write(t, filepath.Join(root, scanner+".json"), data)
	}
	require.NoError(t, ApplyAdvisories("quay.io/stackstate/hadoop:3.5.0-so38", filepath.Join(root, "trivy.json"),
		filepath.Join(root, "grype.json"), filepath.Join(root, "documents.txt"), filepath.Join(root, "suppressed.json")))
	trivy, err := readObject(filepath.Join(root, "trivy.json"))
	require.NoError(t, err)
	var results []struct{ Vulnerabilities []json.RawMessage }
	require.NoError(t, json.Unmarshal(trivy["Results"], &results))
	require.Empty(t, results[0].Vulnerabilities)
	grype, err := readObject(filepath.Join(root, "grype.json"))
	require.NoError(t, err)
	require.JSONEq(t, `[]`, string(grype["matches"]))
	data, err := os.ReadFile(filepath.Join(root, "suppressed.json"))
	require.NoError(t, err)
	var evidence []advisorySuppression
	require.NoError(t, json.Unmarshal(data, &evidence))
	require.Len(t, evidence, 2)
	require.Equal(t, "SUSE-SU-2026:5493-1", evidence[0].Advisory)
	require.Equal(t, "CVE-2026-103111", evidence[1].Vulnerability)
	for _, row := range evidence {
		require.NotEmpty(t, row.Finding)
		require.Equal(t, "not_affected", row.Status)
		require.Equal(t, filepath.Join(root, "vex.json"), row.Source)
	}
}

func TestSUSECVEsRequireVendorReferences(t *testing.T) {
	require.Equal(t, []string{"CVE-2026-103111"}, suseCVEs([]string{
		"https://www.suse.com/security/cve/CVE-2026-103111/",
		"https://www.suse.com/security/cve/CVE-2026-103111",
		"https://example.com/security/cve/CVE-2026-00001",
		"https://www.suse.com.example.com/security/cve/CVE-2026-00002",
		"https://www.suse.com/security/cve/not-a-cve",
	}))
}

func TestAdvisorySuppressionKeepsUnmatchedFindings(t *testing.T) {
	tests := []struct {
		name, old, replacement string
		input                  string
		trivy, grype           int
	}{
		{"other image", "pkg:oci/hadoop?", "pkg:oci/another-image?", "vex", 1, 1},
		{"other registry", "quay.io%2Fstackstate%2Fhadoop", "example.com%2Fstackstate%2Fhadoop", "vex", 1, 1},
		{"other package", "pkg:rpm/suse/libpcre2-8-0", "pkg:rpm/suse/another-package", "vex", 1, 1},
		{"component version", "pkg:rpm/suse/libpcre2-8-0", "pkg:rpm/suse/libpcre2-8-0@10.42-150600.3.6.1", "vex", 1, 1},
		{"component architecture", "pkg:rpm/suse/libpcre2-8-0", "pkg:rpm/suse/libpcre2-8-0?arch=aarch64", "vex", 1, 1},
		{"component distro", "pkg:rpm/suse/libpcre2-8-0", "pkg:rpm/suse/libpcre2-8-0?distro=sles-15.6", "vex", 1, 1},
		{"component subpath", "pkg:rpm/suse/libpcre2-8-0", "pkg:rpm/suse/libpcre2-8-0#another/file", "vex", 1, 1},
		{"image digest", "pkg:oci/hadoop?", "pkg:oci/hadoop@sha256:another-digest?", "vex", 1, 1},
		{"different advisory", "SUSE-SU-2026:5493-1", "SUSE-SU-2026:9999-1", "vex", 1, 1},
		{"untrusted alias", "www.suse.com/security/cve/", "example.com/security/cve/", "trivy", 0, 1},
		{"other source", "suse-cvrf", "another-source", "trivy", 1, 1},
		{"other CVE", "CVE-2026-103111", "CVE-2026-99999", "grype", 0, 1},
		{"other RPM version", "10.42-150600.3.3.1", "10.42-150600.3.6.1", "grype", 0, 1},
		{"other RPM architecture", "x86_64", "aarch64", "grype", 0, 1},
		{"other RPM distro", "sles-15.7", "sles-15.6", "grype", 0, 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := advisoryInputs(t)
			path := filepath.Join(root, test.input+".json")
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Contains(t, string(data), test.old)
			write(t, path, []byte(strings.ReplaceAll(string(data), test.old, test.replacement)))
			applyAdvisories(t, root, true)
			requireScanCounts(t, root, test.trivy, test.grype)
		})
	}
}

func TestAdvisoryVEXStatusAndPrecedence(t *testing.T) {
	for _, status := range []string{"affected", "under_investigation", "fixed"} {
		for _, override := range []string{"advisory", "newer advisory", "higher priority advisory", "CVE"} {
			t.Run(status+"/"+override, func(t *testing.T) {
				root := advisoryInputs(t)
				path := filepath.Join(root, "vex.json")
				data, err := os.ReadFile(path)
				require.NoError(t, err)
				doc := decoded(t, data)
				changed := doc.Statements[0]
				changed.Status = status
				changed.Justification, changed.ImpactStatement = "", ""
				if status == "affected" {
					changed.ActionStatement = "Upgrade the package."
				}
				switch override {
				case "advisory":
					doc.Statements[0] = changed
				case "newer advisory":
					changed.Timestamp = "2026-12-02T12:00:00Z"
					doc.Statements = append(doc.Statements, changed)
				case "higher priority advisory":
					priority := doc
					priority.Statements = []statement{changed}
					require.NoError(t, writeJSON(filepath.Join(root, "priority.json"), priority))
					write(t, filepath.Join(root, "documents.txt"), []byte(filepath.Join(root, "priority.json")+"\n"+path+"\n"))
				case "CVE":
					changed.Vulnerability.Name = "CVE-2026-103111"
					doc.Statements = append(doc.Statements, changed)
				}
				require.NoError(t, writeJSON(path, doc))
				applyAdvisories(t, root, true)
				trivy, grype := 1, 1
				if status == "fixed" {
					trivy, grype = 0, 0
				} else if override == "CVE" {
					trivy = 0
				}
				requireScanCounts(t, root, trivy, grype)
			})
		}
	}
}

func TestAdvisoryVEXWithoutGrypeAndPreservesOtherFields(t *testing.T) {
	root := advisoryInputs(t)
	before, err := readObject(filepath.Join(root, "trivy.json"))
	require.NoError(t, err)
	applyAdvisories(t, root, false)
	requireScanCounts(t, root, 0, 1)
	after, err := readObject(filepath.Join(root, "trivy.json"))
	require.NoError(t, err)
	for key, raw := range before {
		if key != "Results" {
			require.JSONEq(t, string(raw), string(after[key]), "changed %s", key)
		}
	}
}

func TestAdvisoryVEXAcceptsCleanTrivyReports(t *testing.T) {
	for _, results := range []string{"omitted", "null", "[]", "[{}]", `[{"Vulnerabilities":null}]`} {
		t.Run(results, func(t *testing.T) {
			root := advisoryInputs(t)
			path := filepath.Join(root, "trivy.json")
			before, err := readObject(path)
			require.NoError(t, err)
			delete(before, "Results")
			if results != "omitted" {
				before["Results"] = json.RawMessage(results)
			}
			require.NoError(t, writeJSON(path, before))
			applyAdvisories(t, root, true)
			after, err := readObject(path)
			require.NoError(t, err)
			require.Equal(t, len(before), len(after))
			for key, raw := range before {
				require.JSONEq(t, string(raw), string(after[key]))
			}
			evidence, err := os.ReadFile(filepath.Join(root, "suppressed.json"))
			require.NoError(t, err)
			require.JSONEq(t, `[]`, string(evidence))
		})
	}
}

func TestAdvisoryVEXRetainsUnrelatedFindings(t *testing.T) {
	root := advisoryInputs(t)
	trivyPath, grypePath := filepath.Join(root, "trivy.json"), filepath.Join(root, "grype.json")
	trivy, err := readObject(trivyPath)
	require.NoError(t, err)
	var results []rawObject
	require.NoError(t, json.Unmarshal(trivy["Results"], &results))
	var findings []json.RawMessage
	require.NoError(t, json.Unmarshal(results[0]["Vulnerabilities"], &findings))
	findings = append(findings, json.RawMessage(strings.ReplaceAll(string(findings[0]), "SUSE-SU-2026:5493-1", "SUSE-SU-2026:9999-1")))
	results[0]["Vulnerabilities"], err = json.Marshal(findings)
	require.NoError(t, err)
	trivy["Results"], err = json.Marshal(results)
	require.NoError(t, err)
	require.NoError(t, writeJSON(trivyPath, trivy))
	grype, err := readObject(grypePath)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(grype["matches"], &findings))
	findings = append(findings, json.RawMessage(strings.ReplaceAll(string(findings[0]), "CVE-2026-103111", "CVE-2026-99999")))
	grype["matches"], err = json.Marshal(findings)
	require.NoError(t, err)
	require.NoError(t, writeJSON(grypePath, grype))
	applyAdvisories(t, root, true)
	requireScanCounts(t, root, 1, 1)
}

func TestAdvisoryVEXRejectsInvalidEvidenceBeforeChangingReports(t *testing.T) {
	for _, input := range []string{"vex", "trivy", "grype"} {
		t.Run(input, func(t *testing.T) {
			root := advisoryInputs(t)
			write(t, filepath.Join(root, input+".json"), []byte(`invalid`))
			before, err := os.ReadFile(filepath.Join(root, "trivy.json"))
			require.NoError(t, err)
			require.Error(t, ApplyAdvisories("quay.io/stackstate/hadoop:3.5.0-so38", filepath.Join(root, "trivy.json"),
				filepath.Join(root, "grype.json"), filepath.Join(root, "documents.txt"), filepath.Join(root, "suppressed.json")))
			after, err := os.ReadFile(filepath.Join(root, "trivy.json"))
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func advisoryInputs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, input := range []string{"csaf", "trivy", "grype"} {
		data, err := os.ReadFile("testdata/suse-advisory." + input + ".json")
		require.NoError(t, err)
		if input == "csaf" {
			data, err = Convert(data)
			require.NoError(t, err)
			input = "vex"
		}
		write(t, filepath.Join(root, input+".json"), data)
	}
	write(t, filepath.Join(root, "documents.txt"), []byte(filepath.Join(root, "vex.json")+"\n"))
	return root
}

func applyAdvisories(t *testing.T, root string, withGrype bool) {
	t.Helper()
	grype := ""
	if withGrype {
		grype = filepath.Join(root, "grype.json")
	}
	require.NoError(t, ApplyAdvisories("quay.io/stackstate/hadoop:3.5.0-so38", filepath.Join(root, "trivy.json"),
		grype, filepath.Join(root, "documents.txt"), filepath.Join(root, "suppressed.json")))
}

func requireScanCounts(t *testing.T, root string, trivyCount, grypeCount int) {
	t.Helper()
	trivy, err := readObject(filepath.Join(root, "trivy.json"))
	require.NoError(t, err)
	var results []struct{ Vulnerabilities []json.RawMessage }
	require.NoError(t, json.Unmarshal(trivy["Results"], &results))
	require.Len(t, results[0].Vulnerabilities, trivyCount)
	grype, err := readObject(filepath.Join(root, "grype.json"))
	require.NoError(t, err)
	var matches []json.RawMessage
	require.NoError(t, json.Unmarshal(grype["matches"], &matches))
	require.Len(t, matches, grypeCount)
}

func TestSUSERPMIdentityMustAgree(t *testing.T) {
	trivy := "pkg:rpm/suse/libpcre2-8-0@10.42-150600.3.3.1?arch=x86_64&distro=sles-15.7"
	grype := "pkg:rpm/sles/libpcre2-8-0@10.42-150600.3.3.1?arch=x86_64&distro=sles-15.7&upstream=pcre2.src.rpm"
	require.True(t, sameSUSERPM(trivy, grype))
	for _, pair := range []struct{ old, new string }{
		{"rpm/sles", "rpm/redhat"}, {"rpm/", "deb/"}, {"libpcre2-8-0", "pcre2"},
		{"3.3.1", "3.6.1"}, {"x86_64", "aarch64"}, {"sles-15.7", "sles-15.6"},
	} {
		t.Run(pair.new, func(t *testing.T) {
			require.False(t, sameSUSERPM(trivy, strings.ReplaceAll(grype, pair.old, pair.new)))
		})
	}
	require.False(t, sameSUSERPM("invalid", grype))
	require.False(t, sameSUSERPM(trivy, "invalid"))
}

func TestReportImagePURLRecognizesDockerHubAliases(t *testing.T) {
	metadata := json.RawMessage(`{"Reference":"stackstate/stackstate-cli2@sha256:abc","RepoDigests":["stackstate/stackstate-cli2@sha256:abc"]}`)
	for _, image := range []string{
		"docker.io/stackstate/stackstate-cli2@sha256:abc",
		"index.docker.io/stackstate/stackstate-cli2@sha256:abc",
		"stackstate/stackstate-cli2@sha256:abc",
	} {
		purl, err := reportImagePURL(image, metadata)
		require.NoError(t, err)
		require.Equal(t, "pkg:oci/stackstate-cli2@sha256%3Aabc?repository_url=index.docker.io%2Fstackstate%2Fstackstate-cli2", purl)
	}
	_, err := reportImagePURL("quay.io/stackstate/stackstate-cli2@sha256:abc", metadata)
	require.Error(t, err)
	_, err = reportImagePURL("docker.io/stackstate/stackstate-cli2@sha256:different", metadata)
	require.Error(t, err)
}

func TestImageRepositoryCanonicalNames(t *testing.T) {
	for image, want := range map[string]string{
		"busybox:latest":                    "index.docker.io/library/busybox",
		"docker.io/busybox:latest":          "index.docker.io/library/busybox",
		"index.docker.io/library/busybox:1": "index.docker.io/library/busybox",
		"localhost:5000/test/image:1":       "localhost:5000/test/image",
		"localhost/test/image:1":            "localhost/test/image",
		"quay.io/stackstate/hadoop:1":       "quay.io/stackstate/hadoop",
	} {
		require.Equal(t, want, imageRepository(image), image)
	}
}

func TestAdvisoryVEXMatchesDockerHubSpellings(t *testing.T) {
	for _, published := range []string{"index.docker.io", "docker.io"} {
		for _, input := range []string{"index.docker.io/", "docker.io/", ""} {
			t.Run(published+"/"+input, func(t *testing.T) {
				root := advisoryInputs(t)
				path := filepath.Join(root, "vex.json")
				data, err := os.ReadFile(path)
				require.NoError(t, err)
				doc := decoded(t, data)
				doc.Statements[0].Products[0].ID = "pkg:oci/hadoop?repository_url=" + published + "%2Fsuse-observability%2Fhadoop"
				require.NoError(t, writeJSON(path, doc))
				trivyPath := filepath.Join(root, "trivy.json")
				report, err := readObject(trivyPath)
				require.NoError(t, err)
				report["Metadata"] = json.RawMessage(`{"Reference":"suse-observability/hadoop:1","RepoDigests":["suse-observability/hadoop@sha256:abc"]}`)
				require.NoError(t, writeJSON(trivyPath, report))
				require.NoError(t, ApplyAdvisories(input+"suse-observability/hadoop:1", trivyPath,
					filepath.Join(root, "grype.json"), filepath.Join(root, "documents.txt"), filepath.Join(root, "suppressed.json")))
				requireScanCounts(t, root, 0, 0)
			})
		}
	}
}

func TestDockerHubAliasesKeepLatestAssessment(t *testing.T) {
	root := advisoryInputs(t)
	path := filepath.Join(root, "vex.json")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	doc := decoded(t, data)
	doc.Statements[0].Products[0].ID = "pkg:oci/hadoop?repository_url=index.docker.io%2Fsuse-observability%2Fhadoop"
	latest := doc.Statements[0]
	latest.Products = append([]product(nil), latest.Products...)
	latest.Products[0].ID = "pkg:oci/hadoop?repository_url=docker.io%2Fsuse-observability%2Fhadoop"
	latest.Status, latest.Justification, latest.ImpactStatement = "under_investigation", "", ""
	latest.Timestamp = "2026-12-02T12:00:00Z"
	doc.Statements = append(doc.Statements, latest)
	require.NoError(t, writeJSON(path, doc))
	trivyPath := filepath.Join(root, "trivy.json")
	report, err := readObject(trivyPath)
	require.NoError(t, err)
	report["Metadata"] = json.RawMessage(`{"Reference":"suse-observability/hadoop:1","RepoDigests":["suse-observability/hadoop@sha256:abc"]}`)
	require.NoError(t, writeJSON(trivyPath, report))
	require.NoError(t, ApplyAdvisories("docker.io/suse-observability/hadoop:1", trivyPath,
		filepath.Join(root, "grype.json"), filepath.Join(root, "documents.txt"), filepath.Join(root, "suppressed.json")))
	requireScanCounts(t, root, 1, 1)
}
