package grypevex

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const suseCSAFBase = "https://ftp.suse.com/pub/projects/security/csaf/"

var (
	suseAdvisoryID = regexp.MustCompile(`^SUSE-SU-([0-9]{4}):[0-9]+-[0-9]+$`)
	cveID          = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// SUSEAdvisories resolves SUSE advisories from SUSE's published CSAF documents.
// Lookups are cached per run; failures are reported through warn and leave the advisory unresolved.
func SUSEAdvisories(client *http.Client, base string, warn func(error)) AdvisoryAliases {
	cache := map[string][]string{}
	return func(id string) []string {
		if cves, done := cache[id]; done {
			return cves
		}
		cves, err := fetchSUSEAdvisory(client, base, id)
		if err != nil {
			warn(fmt.Errorf("SUSE advisory %s not resolved: %w", id, err))
		}
		cache[id] = cves
		return cves
	}
}

func NewSUSEClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

func fetchSUSEAdvisory(client *http.Client, base, id string) ([]string, error) {
	match := suseAdvisoryID.FindStringSubmatch(id)
	if match == nil {
		return nil, fmt.Errorf("unexpected advisory ID")
	}
	url := base + match[1] + "/" + strings.ToLower(strings.ReplaceAll(id, ":", "_")) + ".json"
	response, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	var document struct {
		Document struct {
			Tracking struct {
				ID string `json:"id"`
			} `json:"tracking"`
		} `json:"document"`
		Vulnerabilities []struct {
			CVE string `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(&document); err != nil {
		return nil, err
	}
	if document.Document.Tracking.ID != id {
		return nil, fmt.Errorf("document tracks %q", document.Document.Tracking.ID)
	}
	var cves []string
	for _, v := range document.Vulnerabilities {
		if cveID.MatchString(v.CVE) && !contains(cves, v.CVE) {
			cves = append(cves, v.CVE)
		}
	}
	if len(cves) == 0 {
		return nil, fmt.Errorf("no CVEs listed")
	}
	return cves, nil
}
