package grypevex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	vex "github.com/openvex/go-vex/pkg/vex"
)

const hadoopImage = "quay.io/stackstate/hadoop:3.5.0-so38"

func TestIndependentGrypeVEX(t *testing.T) {
	for _, test := range []struct {
		name, image, statement, pkg string
		keep                        bool
	}{
		{"matching advisory", hadoopImage, "", "", false},
		{"other image", "quay.io/stackstate/zookeeper:1", "", "", true},
		{"other registry", "example.org/stackstate/hadoop:1", "", "", true},
		{"other package", hadoopImage, "", "pkg:rpm/sles/other@1", true},
		{"exact version", hadoopImage, `pkg:rpm/suse/libpcre2-8-0@10.42-150600.3.3.1?arch=x86_64&distro=sles-15.7`, "", false},
		{"other version", hadoopImage, `pkg:rpm/suse/libpcre2-8-0@99`, "", true},
		{"other architecture", hadoopImage, `pkg:rpm/suse/libpcre2-8-0?arch=aarch64`, "", true},
		{"other distro", hadoopImage, `pkg:rpm/suse/libpcre2-8-0?distro=sles-15.6`, "", true},
		{"required subpath", hadoopImage, `pkg:rpm/suse/libpcre2-8-0#required`, "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, doc, report := grypeInputs(t, test.image)
			if test.statement != "" {
				products := doc["statements"].([]any)[0].(map[string]any)["products"].([]any)
				products[0].(map[string]any)["subcomponents"] = []any{map[string]any{"@id": test.statement}}
			}
			if test.pkg != "" {
				report["matches"].([]any)[0].(map[string]any)["artifact"].(map[string]any)["purl"] = test.pkg
			}
			if kept := applyFixture(t, root, test.image, doc, report); (kept == 1) != test.keep {
				t.Fatalf("kept %d findings, expected keep=%v", kept, test.keep)
			}
		})
	}
}

func TestLatestGrypeAssessmentWinsAcrossAliases(t *testing.T) {
	for _, status := range []string{"affected", "under_investigation", "not_affected", "fixed"} {
		for _, reverse := range []bool{false, true} {
			t.Run(status+map[bool]string{true: "/reverse"}[reverse], func(t *testing.T) {
				root, document, report := grypeInputs(t, hadoopImage)
				original := document["statements"].([]any)[0]
				raw, _ := json.Marshal(original)
				var newer map[string]any
				_ = json.Unmarshal(raw, &newer)
				newer["vulnerability"] = map[string]any{"name": "CVE-2026-103111"}
				newer["timestamp"] = "2099-01-01T00:00:00Z"
				newer["status"] = status
				if status != "not_affected" {
					delete(newer, "justification")
					delete(newer, "impact_statement")
				}
				if status == "affected" {
					newer["action_statement"] = "Investigate and update"
				}
				statements := []any{original, newer}
				if reverse {
					statements = []any{newer, original}
				}
				document["statements"] = statements
				kept := applyFixture(t, root, hadoopImage, document, report)
				want := 1
				if status == "not_affected" || status == "fixed" {
					want = 0
				}
				if kept != want {
					t.Fatalf("latest %s assessment ignored, kept %d", status, kept)
				}
			})
		}
	}
}

func TestEqualTimestampGrypeConflictKeepsFinding(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		root, document, report := grypeInputs(t, hadoopImage)
		original := document["statements"].([]any)[0].(map[string]any)
		raw, _ := json.Marshal(original)
		var other map[string]any
		_ = json.Unmarshal(raw, &other)
		other["status"] = "under_investigation"
		delete(other, "justification")
		delete(other, "impact_statement")
		statements := []any{original, other}
		if reverse {
			statements = []any{other, original}
		}
		document["statements"] = statements
		if kept := applyFixture(t, root, hadoopImage, document, report); kept != 1 {
			t.Fatal("conflicting equal-time assessments suppressed a finding")
		}
	}
}

func TestLatestGrypeAssessmentAcrossDocuments(t *testing.T) {
	root, document, report := grypeInputs(t, hadoopImage)
	_ = applyFixture(t, root, hadoopImage, document, report)
	statement := document["statements"].([]any)[0].(map[string]any)
	statement["status"] = "under_investigation"
	statement["timestamp"] = "2099-01-01T00:00:00Z"
	delete(statement, "justification")
	delete(statement, "impact_statement")
	newer := filepath.Join(root, "newer.json")
	if err := writeJSON(newer, document); err != nil {
		t.Fatal(err)
	}
	for _, paths := range []string{filepath.Join(root, "vex.json") + "\n" + newer, newer + "\n" + filepath.Join(root, "vex.json")} {
		list := filepath.Join(root, "documents.txt")
		if err := os.WriteFile(list, []byte(paths), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(list+".metadata.json", DocumentMetadata{Authorities: map[string]Authority{newer: {Repository: "test", Rank: 0}, filepath.Join(root, "vex.json"): {Repository: "test", Rank: 0}}, AliasMappingComplete: true}); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(root, "filtered.json")
		if err := ApplyGrype(hadoopImage, filepath.Join(root, "original.json"), output, list, filepath.Join(root, "applied.json")); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(output)
		var filtered struct{ Matches []json.RawMessage }
		_ = json.Unmarshal(data, &filtered)
		if len(filtered.Matches) != 1 {
			t.Fatal("older document overrode newer assessment")
		}
	}
}

func TestGrypeGlobalProductsAndUnsupportedRelationships(t *testing.T) {
	for _, test := range []struct {
		name, product string
		kept          int
	}{
		{"package-wide", `{"@id":"pkg:rpm/suse/libpcre2-8-0"}`, 0},
		{"image-wide", `{"@id":"pkg:oci/hadoop?repository_url=quay.io/stackstate/hadoop"}`, 0},
		{"required package child", `{"@id":"pkg:rpm/suse/libpcre2-8-0","subcomponents":[{"@id":"pkg:rpm/suse/other"}]}`, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, document, report := grypeInputs(t, hadoopImage)
			var product any
			_ = json.Unmarshal([]byte(test.product), &product)
			document["statements"].([]any)[0].(map[string]any)["products"] = []any{product}
			if kept := applyFixture(t, root, hadoopImage, document, report); kept != test.kept {
				t.Fatalf("kept %d, expected %d", kept, test.kept)
			}
		})
	}
}

func TestGrypeRepositoryPrecedence(t *testing.T) {
	for _, highStatus := range []string{"not_affected", "affected", "unrelated"} {
		for _, reverse := range []bool{false, true} {
			root, document, report := grypeInputs(t, hadoopImage)
			low, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			var lower map[string]any
			_ = json.Unmarshal(low, &lower)
			highStatement := document["statements"].([]any)[0].(map[string]any)
			lowStatement := lower["statements"].([]any)[0].(map[string]any)
			lowStatement["timestamp"] = "2099-01-01T00:00:00Z"
			if highStatus == "not_affected" {
				lowStatement["status"] = "affected"
				lowStatement["action_statement"] = "Update package"
				delete(lowStatement, "justification")
				delete(lowStatement, "impact_statement")
			} else if highStatus == "unrelated" {
				highStatement["vulnerability"] = map[string]any{"name": "CVE-2099-99999"}
			} else {
				highStatement["action_statement"] = "Update package"
				highStatement["status"] = highStatus
				delete(highStatement, "justification")
				delete(highStatement, "impact_statement")
			}
			_ = applyFixture(t, root, hadoopImage, document, report)
			highPath, lowPath := filepath.Join(root, "vex.json"), filepath.Join(root, "rancher.json")
			if err := writeJSON(lowPath, lower); err != nil {
				t.Fatal(err)
			}
			paths := highPath + "\n" + lowPath
			if reverse {
				paths = lowPath + "\n" + highPath
			}
			list := filepath.Join(root, "documents.txt")
			_ = os.WriteFile(list, []byte(paths), 0o644)
			metadata := DocumentMetadata{Authorities: map[string]Authority{highPath: {Repository: "stackvista", Rank: 0}, lowPath: {Repository: "rancher", Rank: 1}}, AliasMappingComplete: true}
			if err := writeJSON(list+".metadata.json", metadata); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(root, "filtered.json")
			if err := ApplyGrype(hadoopImage, filepath.Join(root, "original.json"), output, list, filepath.Join(root, "applied.json")); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(output)
			var filtered struct{ Matches []json.RawMessage }
			_ = json.Unmarshal(data, &filtered)
			want := 0
			if highStatus == "affected" {
				want = 1
			}
			if len(filtered.Matches) != want {
				t.Fatalf("hub precedence lost for %s, reverse=%v", highStatus, reverse)
			}
		}
	}
}

func TestIncompleteAliasesKeepGrypeFindings(t *testing.T) {
	root, document, report := grypeInputs(t, hadoopImage)
	_ = applyFixture(t, root, hadoopImage, document, report)
	path, list := filepath.Join(root, "vex.json"), filepath.Join(root, "documents.txt")
	if err := writeJSON(list+".metadata.json", DocumentMetadata{Authorities: map[string]Authority{path: {Repository: "test", Rank: 0}}, AliasMappingComplete: false}); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "filtered.json")
	if err := ApplyGrype(hadoopImage, filepath.Join(root, "original.json"), output, list, filepath.Join(root, "applied.json")); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(output)
	var filtered struct{ Matches []json.RawMessage }
	_ = json.Unmarshal(data, &filtered)
	if len(filtered.Matches) != 1 {
		t.Fatal("incomplete aliases permitted a suppression")
	}
	if err := os.Remove(list + ".metadata.json"); err != nil {
		t.Fatal(err)
	}
	if err := ApplyGrype(hadoopImage, filepath.Join(root, "original.json"), output, list, filepath.Join(root, "applied.json")); err == nil {
		t.Fatal("missing authority metadata accepted")
	}
}

func TestGrypeEmptyRelatedIDCannotMatchAnUnrelatedStatement(t *testing.T) {
	root, document, report := grypeInputs(t, hadoopImage)
	finding := report["matches"].([]any)[0].(map[string]any)
	finding["vulnerability"].(map[string]any)["id"] = "CVE-2099-99999"
	finding["relatedVulnerabilities"] = []any{map[string]any{"id": ""}}
	if kept := applyFixture(t, root, hadoopImage, document, report); kept != 1 {
		t.Fatal("empty ID matched arbitrary VEX")
	}
}

func TestGrypeSourceIdentityAndCleanReports(t *testing.T) {
	root, document, report := grypeInputs(t, hadoopImage)
	report["matches"] = []any{}
	if kept := applyFixture(t, root, hadoopImage, document, report); kept != 0 {
		t.Fatal("clean report changed")
	}
	for _, image := range []string{"quay.io/other/hadoop:1", "quay.io/stackstate/hadoop:other", hadoopImage + "@sha256:other"} {
		if _, err := grypeImagePURL(image, json.RawMessage(`{"type":"image","target":{"userInput":"`+hadoopImage+`","manifestDigest":"sha256:original"}}`)); err == nil {
			t.Fatal("incorrect source identity accepted")
		}
	}
}

func TestGrypeDockerHubAndImageConstraints(t *testing.T) {
	for _, image := range []string{"rancher/fleet:1", "docker.io/rancher/fleet:1", "index.docker.io/rancher/fleet:1"} {
		purl, err := grypeImagePURL(image, json.RawMessage(`{"type":"image","target":{"userInput":"rancher/fleet:1","repoDigests":["rancher/fleet@sha256:abc"],"architecture":"amd64"}}`))
		if err != nil {
			t.Fatal(err)
		}
		for _, constraint := range []struct {
			purl string
			want bool
		}{
			{"pkg:oci/fleet@sha256:abc?repository_url=index.docker.io/rancher/fleet&tag=1&arch=amd64", true},
			{"pkg:oci/fleet@sha256:other?repository_url=index.docker.io/rancher/fleet", false},
			{"pkg:oci/fleet?repository_url=quay.io/rancher/fleet", false},
			{"pkg:oci/fleet?repository_url=docker.io/rancher/fleet&tag=other", false},
		} {
			if got := componentMatchesPURL(vex.Component{ID: constraint.purl}, purl); got != constraint.want {
				t.Fatalf("%s against %s = %v", constraint.purl, purl, got)
			}
		}
	}
}

func grypeInputs(t *testing.T, image string) (string, map[string]any, map[string]any) {
	t.Helper()
	csaf, err := os.ReadFile("testdata/suse-advisory.csaf.json")
	if err != nil {
		t.Fatal(err)
	}
	converted, err := Convert(csaf)
	if err != nil {
		t.Fatal(err)
	}
	var document, report map[string]any
	if err := json.Unmarshal(converted, &document); err != nil {
		t.Fatal(err)
	}
	statement := document["statements"].([]any)[0].(map[string]any)
	statement["vulnerability"].(map[string]any)["aliases"] = []string{"CVE-2026-103111"}
	raw, err := os.ReadFile("testdata/suse-advisory.grype.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	report["source"] = map[string]any{"type": "image", "target": map[string]any{"userInput": image, "manifestDigest": "sha256:abc", "architecture": "amd64"}}
	return t.TempDir(), document, report
}

func applyFixture(t *testing.T, root, image string, document, report map[string]any) int {
	t.Helper()
	input, output := filepath.Join(root, "original.json"), filepath.Join(root, "filtered.json")
	path, list := filepath.Join(root, "vex.json"), filepath.Join(root, "documents.txt")
	if err := writeJSON(input, report); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(input)
	if err := writeJSON(path, document); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(list, []byte(path+"\n"), 0o644)
	if err := writeJSON(list+".metadata.json", DocumentMetadata{Authorities: map[string]Authority{path: {Repository: "test", Rank: 0}}, AliasMappingComplete: true}); err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join(root, "applied.json")
	if err := ApplyGrype(image, input, output, list, evidence); err != nil {
		t.Fatal(err)
	}
	retained, _ := os.ReadFile(input)
	if string(retained) != string(original) {
		t.Fatal("original Grype report was overwritten")
	}
	data, _ := os.ReadFile(output)
	var filtered map[string]json.RawMessage
	_ = json.Unmarshal(data, &filtered)
	var matches []json.RawMessage
	_ = json.Unmarshal(filtered["matches"], &matches)
	if len(matches) == 0 && len(report["matches"].([]any)) > 0 {
		data, _ := os.ReadFile(evidence)
		if !strings.Contains(string(data), "CVE-2026-103111") || !strings.Contains(string(data), path) {
			t.Fatal("suppression evidence missing finding or statement source")
		}
	}
	return len(matches)
}
