// Copied into Trivy's pkg/vex by build.sh to cover patches 01 and 03.
package vex_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vex"
)

const patchedOpenVEX = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:test","author":"t","timestamp":"2026-01-01T00:00:00Z","version":1,
"statements":[{"vulnerability":{"name":"%s"},"products":[{"@id":"pkg:deb/debian/bash@5.3"}],"status":"%s","justification":"vulnerable_code_not_in_execute_path"}]}`

const patchedCSAF = `{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"category":"vendor","name":"t","namespace":"https://example.com"},
"title":"t","tracking":{"current_release_date":"2026-01-01T00:00:00Z","id":"t","initial_release_date":"2026-01-01T00:00:00Z","revision_history":[{"date":"2026-01-01T00:00:00Z","number":"1","summary":"t"}],"status":"final","version":"1"}},
"product_tree":{"full_product_names":[{"name":"bash","product_id":"bash","product_identification_helper":{"purl":"pkg:deb/debian/bash@5.3"}}]},
"vulnerabilities":[{"ids":[{"system_name":"SUSE","text":"SUSE-SU-2026:1234-1"}],"product_status":{"known_not_affected":["bash"]},
"flags":[{"label":"vulnerable_code_not_in_execute_path","product_ids":["bash"]}]}]}`

func TestStackVistaPatches(t *testing.T) {
	bash := core.Component{Name: "bash", Version: "5.3", PkgIdentifier: ftypes.PkgIdentifier{
		PURL: &packageurl.PackageURL{Type: packageurl.TypeDebian, Namespace: "debian", Name: "bash", Version: "5.3"},
	}}
	tests := []struct {
		name, vulnerability, first, second string
		notAffected                        bool
	}{
		{"higher hub silent on finding falls through", "CVE-2099-0001", "CVE-2099-0002/not_affected", "CVE-2099-0001/not_affected", true},
		{"higher hub affected stops", "CVE-2099-0001", "CVE-2099-0001/affected", "CVE-2099-0001/not_affected", false},
		{"CSAF ids match advisory findings", "SUSE-SU-2026:1234-1", "csaf", "CVE-2099-0001/not_affected", true},
		{"CSAF ids do not match other findings", "SUSE-SU-2026:9999-1", "csaf", "CVE-2099-0001/not_affected", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, cache := t.TempDir(), t.TempDir()
			t.Setenv("XDG_DATA_HOME", home)
			config := "repositories:\n"
			for _, hub := range []struct{ name, doc string }{{"first", tt.first}, {"second", tt.second}} {
				dir := filepath.Join(cache, "vex", "repositories", hub.name, "0.1")
				require.NoError(t, os.MkdirAll(dir, 0o755))
				format, content := "openvex", ""
				if hub.doc == "csaf" {
					format, content = "csaf", patchedCSAF
				} else {
					id, status, _ := strings.Cut(hub.doc, "/")
					content = fmt.Sprintf(patchedOpenVEX, id, status)
				}
				require.NoError(t, os.WriteFile(filepath.Join(dir, "doc.json"), []byte(content), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "index.json"), []byte(
					`{"updated_at":"2026-01-01T00:00:00Z","packages":[{"id":"pkg:deb/debian/bash","location":"doc.json","format":"`+format+`"}]}`), 0o644))
				config += "  - name: " + hub.name + "\n    url: https://example.com/" + hub.name + "\n    enabled: true\n"
			}
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".trivy", "vex"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(home, ".trivy", "vex", "repository.yaml"), []byte(config), 0o644))

			rs, err := vex.NewRepositorySet(t.Context(), cache)
			require.NoError(t, err)
			_, notAffected := rs.NotAffected(types.DetectedVulnerability{VulnerabilityID: tt.vulnerability, PkgIdentifier: bash.PkgIdentifier}, &bash, nil)
			require.Equal(t, tt.notAffected, notAffected)
		})
	}
}
