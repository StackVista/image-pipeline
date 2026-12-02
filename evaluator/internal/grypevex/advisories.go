package grypevex

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/anchore/packageurl-go"
	vex "github.com/openvex/go-vex/pkg/vex"
)

type rawObject map[string]json.RawMessage

type advisoryAssessment struct {
	ID, PURL, Source, Status string
	Aliases                  []string
}

type advisorySuppression struct {
	Scanner       string          `json:"scanner"`
	Vulnerability string          `json:"vulnerability_id"`
	Package       string          `json:"package_purl"`
	Advisory      string          `json:"advisory_id"`
	Source        string          `json:"source"`
	Status        string          `json:"status"`
	Finding       json.RawMessage `json:"finding"`
}

// ApplyAdvisories supplements scanners that cannot match CSAF advisory identifiers.
func ApplyAdvisories(image, trivyPath, grypePath, listPath, evidencePath string) error {
	list, err := os.ReadFile(listPath)
	if err != nil {
		return err
	}
	var documents []vex.VEX
	var paths []string
	for _, path := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		document, err := vex.Parse(data)
		if err != nil {
			return fmt.Errorf("parse prepared VEX %s: %w", path, err)
		}
		documents, paths = append(documents, *document), append(paths, path)
	}
	if len(documents) == 0 {
		return fmt.Errorf("no prepared VEX documents")
	}
	trivy, err := readObject(trivyPath)
	if err != nil {
		return err
	}
	imagePURL, err := reportImagePURL(image, trivy["Metadata"])
	if err != nil {
		return err
	}
	var results []rawObject
	if raw, present := trivy["Results"]; present {
		if err := json.Unmarshal(raw, &results); err != nil {
			return fmt.Errorf("parse Trivy Results: %w", err)
		}
	}
	assessments := []advisoryAssessment{}
	evidence := []advisorySuppression{}
	for _, result := range results {
		var findings []json.RawMessage
		if raw := result["Vulnerabilities"]; len(raw) != 0 {
			if err := json.Unmarshal(raw, &findings); err != nil {
				return err
			}
		}
		kept := []json.RawMessage{}
		for _, raw := range findings {
			var finding struct {
				ID         string                `json:"VulnerabilityID"`
				Package    struct{ PURL string } `json:"PkgIdentifier"`
				DataSource struct{ ID string }
				References []string
			}
			if err := json.Unmarshal(raw, &finding); err != nil {
				return err
			}
			assessment := advisoryAssessment{ID: finding.ID, PURL: finding.Package.PURL}
			if finding.DataSource.ID == "suse-cvrf" && strings.HasPrefix(finding.ID, "SUSE-") && assessment.PURL != "" {
				assessment, err = matchingAssessment(documents, paths, finding.ID, imagePURL, assessment.PURL)
				if err != nil {
					return err
				}
			}
			if assessment.Status != "not_affected" && assessment.Status != "fixed" {
				kept = append(kept, raw)
				continue
			}
			assessment.Aliases = suseCVEs(finding.References)
			assessments = append(assessments, assessment)
			evidence = append(evidence, advisorySuppression{"trivy", finding.ID, assessment.PURL,
				finding.ID, assessment.Source, assessment.Status, raw})
		}
		if len(kept) != len(findings) {
			result["Vulnerabilities"], err = json.Marshal(kept)
			if err != nil {
				return err
			}
		}
	}
	if _, present := trivy["Results"]; present {
		trivy["Results"], err = json.Marshal(results)
		if err != nil {
			return err
		}
	}
	var grype rawObject
	if grypePath != "" {
		grype, err = readObject(grypePath)
		if err != nil {
			return err
		}
		var findings []json.RawMessage
		if err := json.Unmarshal(grype["matches"], &findings); err != nil {
			return err
		}
		kept := []json.RawMessage{}
		for _, raw := range findings {
			var finding struct {
				Vulnerability struct{ ID string }
				Artifact      struct{ PURL, Type string }
			}
			if err := json.Unmarshal(raw, &finding); err != nil {
				return err
			}
			var matched *advisoryAssessment
			for i := range assessments {
				a := &assessments[i]
				if finding.Artifact.Type == "rpm" && contains(a.Aliases, finding.Vulnerability.ID) &&
					sameSUSERPM(a.PURL, finding.Artifact.PURL) {
					explicit, err := matchingAssessment(documents, paths, finding.Vulnerability.ID, imagePURL, a.PURL)
					if err != nil {
						return err
					}
					if explicit.Status != "" && explicit.Status != "not_affected" && explicit.Status != "fixed" {
						continue
					}
					matched = a
					break
				}
			}
			if matched == nil {
				kept = append(kept, raw)
				continue
			}
			evidence = append(evidence, advisorySuppression{"grype", finding.Vulnerability.ID,
				finding.Artifact.PURL, matched.ID, matched.Source, matched.Status, raw})
		}
		grype["matches"], err = json.Marshal(kept)
		if err != nil {
			return err
		}
	}
	if err := writeJSON(evidencePath, evidence); err != nil {
		return err
	}
	if err := writeJSON(trivyPath, trivy); err != nil {
		return err
	}
	if grypePath != "" {
		if err := writeJSON(grypePath, grype); err != nil {
			return err
		}
	}
	fmt.Printf("Applied advisory VEX to %d scanner finding(s); evidence: %s\n", len(evidence), evidencePath)
	return nil
}

func matchingAssessment(documents []vex.VEX, paths []string, id, image, purl string) (advisoryAssessment, error) {
	assessment := advisoryAssessment{ID: id, PURL: purl}
	for i, document := range documents {
		var matches []vex.Statement
		for _, match := range document.Statements {
			if match.Vulnerability.Matches(id) && statementMatchesScope(match, image, purl) {
				matches = append(matches, match)
			}
		}
		if len(matches) == 0 {
			continue
		}
		var timestamp time.Time
		if document.Timestamp != nil {
			timestamp = *document.Timestamp
		}
		vex.SortStatements(matches, timestamp)
		latest := matches[len(matches)-1]
		if err := latest.Validate(); err != nil {
			return assessment, fmt.Errorf("invalid matching VEX statement in %s: %w", paths[i], err)
		}
		assessment.Status, assessment.Source = string(latest.Status), paths[i]
		break
	}
	return assessment, nil
}

func statementMatchesScope(statement vex.Statement, image, purl string) bool {
	for _, product := range statement.Products {
		if !componentMatchesPURL(product.Component, image) {
			continue
		}
		if len(product.Subcomponents) == 0 {
			return true
		}
		for _, component := range product.Subcomponents {
			if componentMatchesPURL(component.Component, purl) {
				return true
			}
		}
	}
	return false
}

func componentMatchesPURL(component vex.Component, target string) bool {
	t, err := packageurl.FromString(target)
	if err != nil {
		return false
	}
	for _, candidate := range []string{component.ID, component.Identifiers[vex.PURL]} {
		p, err := packageurl.FromString(candidate)
		// go-vex's PURL matcher ignores subpaths.
		if err == nil && (p.Subpath == "" || p.Subpath == t.Subpath) && vex.PurlMatches(canonicalPURL(p), canonicalPURL(t)) {
			return true
		}
	}
	return false
}

func canonicalPURL(p packageurl.PackageURL) string {
	if p.Type == "oci" {
		for i, qualifier := range p.Qualifiers {
			if qualifier.Key == "repository_url" {
				p.Qualifiers[i].Value = canonicalRepository(qualifier.Value)
			}
		}
	}
	return p.String()
}

func reportImagePURL(image string, metadata json.RawMessage) (string, error) {
	var source struct {
		Reference   string
		RepoDigests []string
		ImageConfig struct{ Architecture string }
	}
	if err := json.Unmarshal(metadata, &source); err != nil {
		return "", err
	}
	repository := imageRepository(image)
	if source.Reference != "" && imageRepository(source.Reference) != repository {
		return "", fmt.Errorf("Trivy report image does not match %s", image)
	}
	var digest string
	for _, reference := range source.RepoDigests {
		if repo, version, ok := strings.Cut(reference, "@"); ok && imageRepository(repo) == repository {
			digest = version
			break
		}
	}
	if _, requested, ok := strings.Cut(image, "@"); ok && requested != digest {
		return "", fmt.Errorf("Trivy report digest does not match %s", image)
	}
	qualifiers := packageurl.Qualifiers{{Key: "repository_url", Value: repository}}
	if source.ImageConfig.Architecture != "" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "arch", Value: source.ImageConfig.Architecture})
	}
	name := repository[strings.LastIndex(repository, "/")+1:]
	return packageurl.NewPackageURL("oci", "", name, digest, qualifiers, "").String(), nil
}

func imageRepository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return canonicalRepository(image)
}

func canonicalRepository(image string) string {
	image = strings.TrimPrefix(image, "index.docker.io/")
	first, rest, hasSlash := strings.Cut(image, "/")
	if first == "docker.io" {
		if !strings.Contains(rest, "/") {
			rest = "library/" + rest
		}
		return "index.docker.io/" + rest
	}
	if !hasSlash {
		return "index.docker.io/library/" + image
	}
	if first != "localhost" && !strings.ContainsAny(first, ".:") {
		return "index.docker.io/" + image
	}
	return image
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func suseCVEs(references []string) []string {
	var aliases []string
	for _, reference := range references {
		u, err := url.Parse(reference)
		if err != nil || u.Scheme != "https" || u.Host != "www.suse.com" {
			continue
		}
		id, ok := strings.CutPrefix(strings.TrimSuffix(u.Path, "/"), "/security/cve/")
		if ok && cveID.MatchString(id) && !contains(aliases, id) {
			aliases = append(aliases, id)
		}
	}
	return aliases
}

func sameSUSERPM(trivy, grype string) bool {
	t, err := packageurl.FromString(trivy)
	if err != nil {
		return false
	}
	g, err := packageurl.FromString(grype)
	if err != nil || t.Type != "rpm" || g.Type != "rpm" || t.Namespace != "suse" ||
		(g.Namespace != "suse" && g.Namespace != "sles") || t.Name != g.Name || t.Version == "" || t.Version != g.Version || t.Subpath != g.Subpath {
		return false
	}
	tq, gq := t.Qualifiers.Map(), g.Qualifiers.Map()
	if !strings.HasPrefix(tq["distro"], "sles-") || tq["arch"] == "" {
		return false
	}
	for key, value := range tq {
		if gq[key] != value {
			return false
		}
	}
	return true
}

func readObject(path string) (rawObject, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var object rawObject
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if object == nil {
		return nil, fmt.Errorf("expected a JSON object in %s", path)
	}
	return object, nil
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
