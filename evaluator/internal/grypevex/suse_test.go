package grypevex

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	vex "github.com/openvex/go-vex/pkg/vex"
)

func zookeeperInput(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/conversion/rancher-zookeeper/input.csaf.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestConvertWithAdvisoriesEmitsResolvedSUSEAdvisories(t *testing.T) {
	aliases := func(id string) []string {
		if id == "SUSE-SU-2026:2485-1" {
			return []string{"CVE-2099-0001"}
		}
		return nil
	}
	data, err := ConvertWithAdvisories(zookeeperInput(t), aliases)
	if err != nil {
		t.Fatal(err)
	}
	document, err := vex.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	image := "pkg:oci/zookeeper?repository_url=quay.io/stackstate/zookeeper"
	statements := document.Matches("CVE-2099-0001", image, []string{"pkg:rpm/sles/libfdisk1@2.40.4-150700.4.3.1?arch=x86_64&distro=sles-15.7"})
	if len(statements) != 1 || statements[0].Vulnerability.Name != "SUSE-SU-2026:2485-1" ||
		statements[0].Status != vex.StatusNotAffected {
		t.Fatalf("resolved advisory did not match Grype's CVE and SLES package: %+v", statements)
	}
	if len(document.Matches("CVE-2099-0001", image, []string{"pkg:rpm/sles/glibc"})) != 0 {
		t.Fatal("advisory statement escaped its component scope")
	}
	for _, s := range document.Statements {
		if s.Vulnerability.Name == "SUSE-SU-2026:2528-1" {
			t.Fatal("unresolved advisory produced a statement")
		}
	}
	unresolved, err := Convert(zookeeperInput(t))
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := vex.Parse(unresolved)
	if err != nil {
		t.Fatal(err)
	}
	if len(document.Statements) != len(baseline.Statements)+2 {
		t.Fatalf("expected two added advisory statements, got %d vs %d", len(document.Statements), len(baseline.Statements))
	}
}

func TestPrepareResolvesAdvisoriesOnlyForTheScannedImage(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "repository.yaml")
	write(t, config, []byte("repositories:\n  - name: rancher\n    enabled: true\n"))
	hub := filepath.Join(root, "cache/rancher/0.1")
	write(t, filepath.Join(hub, "index.json"), []byte(`{"packages":[`+
		`{"id":"pkg:oci/zookeeper?repository_url=quay.io%2Fstackstate%2Fzookeeper","format":"csaf","location":"zookeeper.json"},`+
		`{"id":"pkg:oci/other?repository_url=quay.io%2Fstackstate%2Fother","format":"csaf","location":"other.json"}]}`))
	write(t, filepath.Join(hub, "zookeeper.json"), zookeeperInput(t))
	write(t, filepath.Join(hub, "other.json"), zookeeperInput(t))
	lookups := 0
	aliases := func(string) []string { lookups++; return nil }

	if _, problems := PrepareForImage(filepath.Join(root, "cache"), config, filepath.Join(root, "a"), "quay.io/stackstate/unrelated:1", aliases); len(problems) != 0 || lookups != 0 {
		t.Fatalf("looked up advisories for an unrelated image: %d %v", lookups, problems)
	}
	if _, problems := PrepareForImage(filepath.Join(root, "cache"), config, filepath.Join(root, "b"), "quay.io/stackstate/zookeeper:3.9@sha256:abc", aliases); len(problems) != 0 || lookups == 0 {
		t.Fatalf("did not look up advisories for the scanned image: %d %v", lookups, problems)
	}
	perDocument := lookups
	lookups = 0
	if _, problems := PrepareForImage(filepath.Join(root, "cache"), config, filepath.Join(root, "c"), "zookeeper", aliases); len(problems) != 0 || lookups != perDocument {
		t.Fatalf("resolved advisories outside the scanned image's documents: %d vs %d", lookups, perDocument)
	}

	shared := filepath.Join(root, "shared")
	config = filepath.Join(shared, "repository.yaml")
	write(t, config, []byte("repositories:\n  - name: rancher\n    enabled: true\n"))
	hub = filepath.Join(shared, "cache/rancher/0.1")
	write(t, filepath.Join(hub, "index.json"), []byte(`{"packages":[`+
		`{"id":"pkg:oci/other?repository_url=quay.io%2Fstackstate%2Fother","format":"csaf","location":"zookeeper.json"},`+
		`{"id":"pkg:oci/zookeeper?repository_url=quay.io%2Fstackstate%2Fzookeeper","format":"csaf","location":"zookeeper.json"}]}`))
	write(t, filepath.Join(hub, "zookeeper.json"), zookeeperInput(t))
	lookups = 0
	if _, problems := PrepareForImage(filepath.Join(shared, "cache"), config, filepath.Join(shared, "out"), "quay.io/stackstate/zookeeper:3.9", aliases); len(problems) != 0 || lookups != perDocument {
		t.Fatalf("shared document was not resolved for the scanned image: %d vs %d %v", lookups, perDocument, problems)
	}
}

func TestSUSEAdvisories(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Path {
		case "/2026/suse-su-2026_5493-1.json":
			_, _ = w.Write([]byte(`{"document":{"tracking":{"id":"SUSE-SU-2026:5493-1"}},"vulnerabilities":[{"cve":"CVE-2026-103111"},{"cve":"CVE-2026-103111"},{"cve":"not-a-cve"}]}`))
		case "/2026/suse-su-2026_1-1.json":
			_, _ = w.Write([]byte(`{"document":{"tracking":{"id":"SUSE-SU-2026:2-1"}},"vulnerabilities":[{"cve":"CVE-2026-1"}]}`))
		case "/2026/suse-su-2026_5-1.json":
			if requests == 5 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"document":{"tracking":{"id":"SUSE-SU-2026:5-1"}},"vulnerabilities":[{"cve":"CVE-2026-5555"}]}`))
		case "/2026/suse-su-2026_3-1.json":
			_, _ = w.Write([]byte(`{"document":{"tracking":{"id":"SUSE-SU-2026:3-1"}},"vulnerabilities":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	var warnings []error
	resolve := SUSEAdvisories(server.Client(), server.URL+"/", func(err error) { warnings = append(warnings, err) })

	for range 2 {
		if cves := resolve("SUSE-SU-2026:5493-1"); len(cves) != 1 || cves[0] != "CVE-2026-103111" {
			t.Fatalf("unexpected CVEs: %v", cves)
		}
	}
	if requests != 1 {
		t.Fatalf("advisory was fetched %d times", requests)
	}
	for _, id := range []string{"SUSE-SU-2026:1-1", "SUSE-SU-2026:3-1", "SUSE-SU-2026:4-1"} {
		if cves := resolve(id); cves != nil {
			t.Fatalf("%s resolved to %v", id, cves)
		}
	}
	if len(warnings) != 3 || errors.Unwrap(warnings[0]) == nil || requests != 4 {
		t.Fatalf("expected one warning and no retry per permanent failure: %v (%d requests)", warnings, requests)
	}
	if cves := resolve("SUSE-SU-2026:5-1"); len(cves) != 1 || requests != 6 {
		t.Fatalf("transient failure was not retried once: %v (%d requests)", cves, requests)
	}
}
