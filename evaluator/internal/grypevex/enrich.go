package grypevex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/anchore/packageurl-go"
)

const suseAdvisoryBase = "https://ftp.suse.com/pub/projects/security/csaf/"

var suseAdvisoryID = regexp.MustCompile(`^SUSE-SU-[0-9]{4}:[0-9]+-[0-9]+$`)
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type advisoryMapping struct {
	Advisory string   `json:"advisory"`
	CVEs     []string `json:"cves"`
	URL      string   `json:"url"`
	SHA256   string   `json:"sha256"`
	File     string   `json:"file"`
	Error    string   `json:"error,omitempty"`
}

type Enrichment struct {
	Documents []string
	Warnings  []error
}

type advisoryLookup func(string) ([]byte, error)

// Enrich prepares scanner inputs without reading either scanner's findings.
func Enrich(documents []string, image, outputDir string) (Enrichment, error) {
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != "https" || request.URL.Host != "ftp.suse.com" || len(via) >= 5 {
				return fmt.Errorf("untrusted SUSE CSAF redirect")
			}
			return nil
		},
	}
	return enrich(documents, image, outputDir, func(id string) ([]byte, error) {
		data, err := downloadAdvisory(client, advisoryURL(id))
		if err != nil {
			return nil, err
		}
		checksum, err := downloadAdvisory(client, advisoryURL(id)+".sha256")
		if err != nil {
			return nil, err
		}
		if err := verifyAdvisoryChecksum(data, checksum); err != nil {
			return nil, fmt.Errorf("SUSE CSAF %s: %w", id, err)
		}
		return data, nil
	})
}

func downloadAdvisory(client *http.Client, address string) ([]byte, error) {
	response, err := client.Get(address)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SUSE CSAF download: HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 16*1024*1024+1))
	if len(data) > 16*1024*1024 {
		return nil, fmt.Errorf("SUSE CSAF exceeds size limit")
	}
	return data, err
}

func verifyAdvisoryChecksum(data, checksum []byte) error {
	fields := strings.Fields(string(checksum))
	if len(fields) != 2 || fields[0] != fmt.Sprintf("%x", sha256.Sum256(data)) {
		return fmt.Errorf("advisory checksum mismatch")
	}
	return nil
}

func enrich(documents []string, image, outputDir string, lookup advisoryLookup) (Enrichment, error) {
	var result Enrichment
	if image == "" {
		return result, fmt.Errorf("image is required for Grype VEX preparation")
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return result, err
	}
	mappings := map[string]advisoryMapping{}
	for _, path := range documents {
		data, err := os.ReadFile(path)
		if err != nil {
			return result, err
		}
		var document map[string]json.RawMessage
		if err := json.Unmarshal(data, &document); err != nil {
			return result, err
		}
		var statements []map[string]json.RawMessage
		if err := json.Unmarshal(document["statements"], &statements); err != nil {
			return result, err
		}
		changed := false
		for _, statement := range statements {
			var products []map[string]json.RawMessage
			if err := json.Unmarshal(statement["products"], &products); err != nil {
				return result, err
			}
			if !productsMayApply(products, image) {
				continue
			}
			var vulnerability map[string]json.RawMessage
			if err := json.Unmarshal(statement["vulnerability"], &vulnerability); err != nil {
				return result, err
			}
			var name string
			var aliases []string
			if raw := vulnerability["name"]; raw != nil {
				if err := json.Unmarshal(raw, &name); err != nil {
					return result, err
				}
			}
			if raw := vulnerability["aliases"]; raw != nil {
				if err := json.Unmarshal(raw, &aliases); err != nil {
					return result, err
				}
			}
			for _, id := range append([]string{name}, aliases...) {
				if !suseAdvisoryID.MatchString(id) {
					continue
				}
				mapping, exists := mappings[id]
				if !exists {
					if len(result.Warnings) > 0 {
						mappings[id] = advisoryMapping{Advisory: id, URL: advisoryURL(id), Error: "not resolved after an earlier advisory failure"}
						continue
					}
					raw, err := lookup(id)
					mapping = advisoryMapping{Advisory: id, URL: advisoryURL(id)}
					if err == nil {
						mapping.File = filepath.Join(outputDir, strings.ReplaceAll(id, ":", "-")+".json")
						if err := os.WriteFile(mapping.File, raw, 0o644); err != nil {
							return result, err
						}
						mapping.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
						mapping.CVEs, err = parseSUSEAdvisory(raw, id)
					}
					if err != nil {
						mapping.Error = err.Error()
						result.Warnings = append(result.Warnings, fmt.Errorf("SUSE advisory %s unavailable; Grype VEX disabled for this scan: %w", id, err))
					}
					mappings[id] = mapping
				}
				for _, cve := range mapping.CVEs {
					if cve != name && !contains(aliases, cve) {
						aliases = append(aliases, cve)
					}
				}
				changed = true
			}
			if len(aliases) > 0 {
				vulnerability["aliases"], _ = json.Marshal(aliases)
				statement["vulnerability"], _ = json.Marshal(vulnerability)
			}

		}
		if changed {
			document["statements"], _ = json.Marshal(statements)
			data, err = json.MarshalIndent(document, "", "  ")
			if err != nil {
				return result, err
			}
			path = filepath.Join(outputDir, fmt.Sprintf("%x.openvex.json", sha256.Sum256(data)))
			if err := os.WriteFile(path, data, 0o644); err != nil {
				return result, err
			}
		}
		result.Documents = append(result.Documents, path)
	}
	manifest, err := json.MarshalIndent(mappings, "", "  ")
	if err != nil {
		return result, err
	}
	if err := os.WriteFile(filepath.Join(outputDir, "suse-advisories.json"), manifest, 0o644); err != nil {
		return result, err
	}
	return result, nil
}

func advisoryURL(id string) string {
	colon := strings.IndexByte(id, ':')
	year := id[colon-4 : colon]
	return suseAdvisoryBase + year + "/" + strings.ToLower(strings.ReplaceAll(id, ":", "_")) + ".json"
}

func parseSUSEAdvisory(data []byte, id string) ([]string, error) {
	var document struct {
		Document struct {
			Category string `json:"category"`
			Version  string `json:"csaf_version"`
			Tracking struct {
				ID string `json:"id"`
			} `json:"tracking"`
		} `json:"document"`
		Vulnerabilities []struct {
			CVE string `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse SUSE CSAF %s: %w", id, err)
	}
	if document.Document.Tracking.ID != id || document.Document.Category != "csaf_security_advisory" || document.Document.Version != "2.0" {
		return nil, fmt.Errorf("SUSE CSAF identity or schema does not match %s", id)
	}
	var cves []string
	for _, vulnerability := range document.Vulnerabilities {
		if !cveID.MatchString(vulnerability.CVE) {
			return nil, fmt.Errorf("invalid CVE in SUSE CSAF %s: %q", id, vulnerability.CVE)
		}
		if !contains(cves, vulnerability.CVE) {
			cves = append(cves, vulnerability.CVE)
		}
	}
	if len(cves) == 0 {
		return nil, fmt.Errorf("SUSE CSAF %s contains no structured CVE identifiers", id)
	}
	return cves, nil
}

func productsMayApply(products []map[string]json.RawMessage, image string) bool {
	for _, product := range products {
		ids := componentPURLs(product)
		if len(ids) == 0 {
			return true
		}
		for _, id := range ids {
			p, err := packageurl.FromString(id)
			if err != nil || p.Type != "oci" {
				return true
			}
			repository := p.Qualifiers.Map()["repository_url"]
			if repository == "" || canonicalRepository(repository) == imageRepository(image) {
				return true
			}
		}
	}
	return false
}

func componentPURLs(component map[string]json.RawMessage) []string {
	var id string
	var identifiers map[string]string
	_ = json.Unmarshal(component["@id"], &id)
	_ = json.Unmarshal(component["identifiers"], &identifiers)
	var result []string
	for _, candidate := range []string{id, identifiers["purl"]} {
		if strings.HasPrefix(candidate, "pkg:") {
			result = append(result, candidate)
		}
	}
	return result
}
