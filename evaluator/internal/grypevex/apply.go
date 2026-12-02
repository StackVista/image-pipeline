package grypevex

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/anchore/packageurl-go"
	vex "github.com/openvex/go-vex/pkg/vex"
)

type grypeFinding struct {
	Vulnerability          struct{ ID string }
	RelatedVulnerabilities []struct{ ID string }
	Artifact               struct{ PURL string }
}

type assessment struct {
	Authority Authority     `json:"authority"`
	Source    string        `json:"source"`
	Statement vex.Statement `json:"statement"`
	Timestamp time.Time     `json:"effective_timestamp"`
}

type suppression struct {
	Assessment assessment      `json:"assessment"`
	Finding    json.RawMessage `json:"finding"`
}

// ApplyGrype keeps the scanner's original report and uses no Trivy output.
func ApplyGrype(image, input, output, list, evidence string) error {
	inputPath, _ := filepath.Abs(input)
	outputPath, _ := filepath.Abs(output)
	if inputPath == outputPath {
		return fmt.Errorf("Grype input and output paths must differ")
	}
	data, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var report map[string]json.RawMessage
	if err := json.Unmarshal(data, &report); err != nil || report == nil {
		return fmt.Errorf("invalid Grype report")
	}
	imagePURL, err := grypeImagePURL(image, report["source"])
	if err != nil {
		return err
	}
	var rawFindings []json.RawMessage
	if err := json.Unmarshal(report["matches"], &rawFindings); err != nil {
		return fmt.Errorf("parse Grype matches: %w", err)
	}
	findings := make([]grypeFinding, len(rawFindings))
	byID := map[string][]int{}
	for i, raw := range rawFindings {
		if err := json.Unmarshal(raw, &findings[i]); err != nil {
			return err
		}
		if findings[i].Vulnerability.ID == "" {
			return fmt.Errorf("Grype finding has no vulnerability ID")
		}
		ids := []string{findings[i].Vulnerability.ID}
		for _, related := range findings[i].RelatedVulnerabilities {
			if related.ID != "" && !contains(ids, related.ID) {
				ids = append(ids, related.ID)
			}
		}
		for _, id := range ids {
			byID[id] = append(byID[id], i)
		}
	}
	paths, err := os.ReadFile(list)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(paths)) == "" {
		return fmt.Errorf("no prepared VEX documents")
	}
	data, err = os.ReadFile(list + ".metadata.json")
	if err != nil {
		return err
	}
	var metadata DocumentMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return err
	}
	selected := make([]*assessment, len(findings))
	unresolved := map[int]int{}
	unsupported := 0
	for _, path := range strings.Split(strings.TrimSpace(string(paths)), "\n") {
		authority, exists := metadata.Authorities[path]
		if !exists || authority.Rank < 0 {
			return fmt.Errorf("VEX document authority missing or invalid for %s", path)
		}
		if !metadata.AliasMappingComplete {
			// An unresolved advisory could contain a conflicting CVE assessment.
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		document, err := vex.Parse(data)
		if err != nil {
			return fmt.Errorf("parse VEX %s: %w", path, err)
		}
		for _, statement := range document.Statements {
			ids := append([]string{string(statement.Vulnerability.Name), statement.Vulnerability.ID}, vulnerabilityAliases(statement)...)
			candidates := map[int]bool{}
			for _, id := range ids {
				if id == "" {
					continue
				}
				for _, i := range byID[id] {
					candidates[i] = true
				}
			}
			for i := range candidates {
				if selected[i] != nil && selected[i].Authority.Rank < authority.Rank {
					continue
				}
				matches, skipped := grypeStatementMatches(statement, imagePURL, findings[i].Artifact.PURL)
				if skipped {
					unsupported++
					if rank, exists := unresolved[i]; !exists || authority.Rank < rank {
						unresolved[i] = authority.Rank
					}
				}
				if !matches {
					continue
				}
				if err := statement.Validate(); err != nil {
					return fmt.Errorf("invalid matching VEX statement in %s: %w", path, err)
				}
				timestamp := time.Time{}
				if document.Timestamp != nil {
					timestamp = *document.Timestamp
				}
				if statement.Timestamp != nil && !statement.Timestamp.IsZero() {
					timestamp = *statement.Timestamp
				}
				previous := selected[i]
				if previous == nil || authority.Rank < previous.Authority.Rank || timestamp.After(previous.Timestamp) ||
					(timestamp.Equal(previous.Timestamp) && !suppressing(statement.Status)) {
					selected[i] = &assessment{authority, path, statement, timestamp}
				}
			}
		}
	}
	kept := []json.RawMessage{}
	removed := []suppression{}
	for i, raw := range rawFindings {
		rank, unknown := unresolved[i]
		if selected[i] == nil || (unknown && rank <= selected[i].Authority.Rank) || !suppressing(selected[i].Statement.Status) {
			kept = append(kept, raw)
		} else {
			removed = append(removed, suppression{*selected[i], raw})
		}
	}
	report["matches"], _ = json.Marshal(kept)
	if err := writeJSON(evidence, struct {
		Suppressions         []suppression `json:"suppressions"`
		Unsupported          int           `json:"unsupported_scope_matches"`
		AliasMappingComplete bool          `json:"alias_mapping_complete"`
	}{removed, unsupported, metadata.AliasMappingComplete}); err != nil {
		return err
	}
	if err := writeJSON(output, report); err != nil {
		return err
	}
	fmt.Printf("Grype VEX suppressed %d finding(s); %d unsupported scope match(es) kept\n", len(removed), unsupported)
	return nil
}

func vulnerabilityAliases(statement vex.Statement) []string {
	ids := make([]string, len(statement.Vulnerability.Aliases))
	for i, id := range statement.Vulnerability.Aliases {
		ids[i] = string(id)
	}
	return ids
}

func suppressing(status vex.Status) bool {
	return status == vex.StatusNotAffected || status == vex.StatusFixed
}

func grypeStatementMatches(statement vex.Statement, image, purl string) (bool, bool) {
	unsupported := false
	for _, product := range statement.Products {
		if componentMatchesPURL(product.Component, image) {
			if len(product.Subcomponents) == 0 {
				return true, unsupported
			}
			for _, component := range product.Subcomponents {
				if componentMatchesPURL(component.Component, purl) {
					return true, unsupported
				}
			}
		} else if componentMatchesPURL(product.Component, purl) {
			if len(product.Subcomponents) == 0 {
				return true, unsupported
			}
			unsupported = true
		}
	}
	return false, unsupported
}

func grypeImagePURL(image string, data json.RawMessage) (string, error) {
	var source struct {
		Type   string
		Target struct {
			UserInput, ManifestDigest, Architecture string
			RepoDigests                             []string
		}
	}
	if err := json.Unmarshal(data, &source); err != nil {
		return "", err
	}
	repository := imageRepository(image)
	if source.Type != "image" || source.Target.UserInput == "" || imageRepository(source.Target.UserInput) != repository {
		return "", fmt.Errorf("Grype report image does not match %s", image)
	}
	_, requested, pinned := strings.Cut(image, "@")
	if !pinned && imageTag(image) != imageTag(source.Target.UserInput) {
		return "", fmt.Errorf("Grype report tag does not match %s", image)
	}
	digest := ""
	for _, reference := range source.Target.RepoDigests {
		if repo, version, ok := strings.Cut(reference, "@"); ok && imageRepository(repo) == repository && (!pinned || version == requested) {
			digest = version
			break
		}
	}
	if digest == "" {
		digest = source.Target.ManifestDigest
	}
	if pinned && requested != digest {
		return "", fmt.Errorf("Grype report digest does not match %s", image)
	}
	qualifiers := packageurl.Qualifiers{{Key: "repository_url", Value: repository}}
	if source.Target.Architecture != "" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "arch", Value: source.Target.Architecture})
	}
	ref, _, _ := strings.Cut(source.Target.UserInput, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "tag", Value: ref[i+1:]})
	}
	name := repository[strings.LastIndex(repository, "/")+1:]
	return packageurl.NewPackageURL("oci", "", name, digest, qualifiers, "").String(), nil
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func imageTag(reference string) string {
	ref, _, pinned := strings.Cut(reference, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[i+1:]
	}
	if pinned {
		return ""
	}
	return "latest"
}
