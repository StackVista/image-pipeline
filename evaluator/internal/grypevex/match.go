package grypevex

import (
	"github.com/anchore/packageurl-go"
	vex "github.com/openvex/go-vex/pkg/vex"
)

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
	if p.Type == "rpm" && p.Namespace == "suse" {
		p.Namespace = "sles"
	}
	if p.Type == "oci" {
		for i, qualifier := range p.Qualifiers {
			if qualifier.Key == "repository_url" {
				p.Qualifiers[i].Value = canonicalRepository(qualifier.Value)
			}
		}
	}
	return p.String()
}
