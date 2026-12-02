package grypevex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	vex "github.com/openvex/go-vex/pkg/vex"
)

func TestEnrichSUSEAdvisoryWithoutScannerReports(t *testing.T) {
	csaf, err := os.ReadFile("testdata/suse-advisory.csaf.json")
	if err != nil {
		t.Fatal(err)
	}
	converted, err := Convert(csaf)
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("testdata/suse-su-2026-5493-1.json")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	input := filepath.Join(root, "input.json")
	if err := os.WriteFile(input, converted, 0o644); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	output := filepath.Join(root, "evidence")
	documents, err := enrich([]string{input}, "quay.io/stackstate/hadoop:3.5.0-so38", output, func(id string) ([]byte, error) {
		lookups++
		if id != "SUSE-SU-2026:5493-1" {
			t.Fatalf("unexpected advisory %s", id)
		}
		return source, nil
	})
	if err != nil || lookups != 1 || len(documents.Documents) != 1 || documents.Documents[0] == input {
		t.Fatalf("independent preparation failed: %v, lookups %d, documents %v", err, lookups, documents)
	}
	data, err := os.ReadFile(documents.Documents[0])
	if err != nil {
		t.Fatal(err)
	}
	document, err := vex.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	image := "pkg:oci/hadoop?repository_url=quay.io/stackstate/hadoop"
	for _, namespace := range []string{"suse"} {
		purl := "pkg:rpm/" + namespace + "/libpcre2-8-0@10.42-150600.3.3.1?arch=x86_64&distro=sles-15.7"
		matches := document.Matches("CVE-2026-103111", image, []string{purl})
		if len(matches) != 1 || matches[0].Status != vex.StatusNotAffected {
			t.Fatalf("CVE alias or %s RPM scope was lost: %s", namespace, data)
		}
	}
	if matches := document.Matches("CVE-2026-103111", "pkg:oci/hadoop?repository_url=quay.io/unrelated/hadoop", []string{"pkg:rpm/sles/libpcre2-8-0"}); len(matches) != 0 {
		t.Fatal("alias escaped its image scope")
	}
	if matches := document.Matches("CVE-2026-103111", image, []string{"pkg:rpm/sles/another-package"}); len(matches) != 0 {
		t.Fatal("alias escaped its package scope")
	}
	manifest, err := os.ReadFile(filepath.Join(output, "suse-advisories.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mappings map[string]advisoryMapping
	if err := json.Unmarshal(manifest, &mappings); err != nil {
		t.Fatal(err)
	}
	mapping := mappings["SUSE-SU-2026:5493-1"]
	if mapping.SHA256 != fmt.Sprintf("%x", sha256.Sum256(source)) || !strings.HasPrefix(mapping.URL, suseAdvisoryBase) {
		t.Fatalf("source evidence missing: %s", manifest)
	}
	retained, err := os.ReadFile(mapping.File)
	if err != nil || string(retained) != string(source) {
		t.Fatal("original CSAF was not retained")
	}
	unchanged, err := os.ReadFile(input)
	if err != nil || string(unchanged) != string(converted) {
		t.Fatal("original VEX document changed")
	}
}

func TestCSAFRequiresMatchingStructuredIdentifiers(t *testing.T) {
	source, err := os.ReadFile("testdata/suse-su-2026-5493-1.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, input string }{
		{"wrong advisory", strings.ReplaceAll(string(source), "5493-1", "5494-1")},
		{"wrong schema", strings.ReplaceAll(string(source), "csaf_security_advisory", "csaf_vex")},
		{"invalid CVE", strings.ReplaceAll(string(source), "CVE-2026-103111", "CVE-unknown")},
		{"no structured CVE", strings.ReplaceAll(string(source), `"cve": "CVE-2026-103111"`, `"notes": "CVE-2026-103111"`)},
		{"invalid JSON", "{"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseSUSEAdvisory([]byte(test.input), "SUSE-SU-2026:5493-1"); err == nil {
				t.Fatal("untrusted mapping accepted")
			}
		})
	}
}

func TestEnrichKeepsInputsUsableWhenMappingIsUnavailable(t *testing.T) {
	csaf, err := os.ReadFile("testdata/suse-advisory.csaf.json")
	if err != nil {
		t.Fatal(err)
	}
	converted, err := Convert(csaf)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	input := filepath.Join(root, "input.json")
	if err := os.WriteFile(input, converted, 0o644); err != nil {
		t.Fatal(err)
	}
	lookup := func(string) ([]byte, error) { return nil, fmt.Errorf("unavailable") }
	documents, err := enrich([]string{input}, "quay.io/unrelated/hadoop:1", root, lookup)
	if err != nil || len(documents.Documents) != 1 || documents.Documents[0] != input {
		t.Fatalf("unrelated advisory fetched: %v", err)
	}
	result, err := enrich([]string{input}, "quay.io/stackstate/hadoop:1", root, lookup)
	if err != nil || len(result.Warnings) != 1 || len(result.Documents) != 1 {
		t.Fatalf("missing mapping did not leave scan inputs usable with a warning: %v, %v", err, result)
	}
}

func TestImageRepositoryCanonicalNames(t *testing.T) {
	for _, image := range []string{"docker.io/rancher/fleet:1", "index.docker.io/rancher/fleet:1", "rancher/fleet:1"} {
		if repository := imageRepository(image); repository != "index.docker.io/rancher/fleet" {
			t.Fatalf("unexpected repository: %s", repository)
		}
	}
	if repository := imageRepository("quay.io/rancher/fleet:1"); repository != "quay.io/rancher/fleet" {
		t.Fatal("unrelated registry changed")
	}
}

func TestSUSEAdvisoryChecksum(t *testing.T) {
	data := []byte(`{"document":{}}`)
	checksum := []byte(fmt.Sprintf("%x  2026/advisory.json\n", sha256.Sum256(data)))
	if err := verifyAdvisoryChecksum(data, checksum); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{nil, []byte("not-a-checksum"), append([]byte("0"), checksum[1:]...)} {
		if err := verifyAdvisoryChecksum(data, invalid); err == nil {
			t.Fatal("invalid advisory checksum accepted")
		}
	}
}
