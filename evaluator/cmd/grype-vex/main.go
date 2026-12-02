package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/StackVista/image-pipeline/evaluator/internal/grypevex"
)

func main() {
	cache := flag.String("cache-dir", "", "Trivy VEX repository cache directory")
	config := flag.String("config", "", "Trivy VEX repository configuration")
	output := flag.String("output-dir", "", "Directory for locally converted VEX documents")
	list := flag.String("documents-list", "", "Output file listing Grype VEX document paths")
	mode := flag.String("mode", "gate", "gate or inform")
	image := flag.String("image", "", "Image whose Grype VEX inputs are prepared")
	apply := flag.Bool("apply-grype", false, "Apply VEX to a Grype report")
	input := flag.String("grype-json", "", "Original Grype JSON report")
	filtered := flag.String("filtered-json", "", "Filtered Grype JSON report")
	evidence := flag.String("suppression-report", "", "Applied Grype VEX evidence")
	flag.Parse()
	if *apply {
		if *image == "" || *input == "" || *filtered == "" || *list == "" || *evidence == "" {
			fmt.Fprintln(os.Stderr, "image, grype-json, filtered-json, documents-list and suppression-report are required")
			os.Exit(2)
		}
		if err := grypevex.ApplyGrype(*image, *input, *filtered, *list, *evidence); err != nil {
			fmt.Fprintln(os.Stderr, "Apply Grype VEX:", err)
			os.Exit(1)
		}
		return
	}
	if *image == "" || *cache == "" || *config == "" || *output == "" || *list == "" ||
		(*mode != "gate" && *mode != "inform") {
		fmt.Fprintln(os.Stderr, "image, cache-dir, config, output-dir, documents-list and a valid mode are required")
		os.Exit(2)
	}
	prepared, problems := grypevex.Prepare(*cache, *config, *output)
	metadata := grypevex.DocumentMetadata{Authorities: map[string]grypevex.Authority{}, AliasMappingComplete: len(problems) == 0}
	if len(problems) == 0 {
		enriched, err := grypevex.Enrich(prepared.Documents, *image, filepath.Join(filepath.Dir(*output), "suse-advisories"))
		if err != nil {
			problems = append(problems, err)
		}
		prepared.Documents = enriched.Documents
		prepared.Warnings = append(prepared.Warnings, enriched.Warnings...)
		metadata.AliasMappingComplete = err == nil && len(enriched.Warnings) == 0
	}
	for i, path := range prepared.Documents {
		metadata.Authorities[path] = prepared.Authorities[i]
	}
	if err := os.MkdirAll(filepath.Dir(*list), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	content := strings.Join(prepared.Documents, "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.WriteFile(*list, []byte(content), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	data, err := json.MarshalIndent(metadata, "", "  ")
	if err == nil {
		err = os.WriteFile(*list+".metadata.json", data, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, problem := range problems {
		fmt.Fprintln(os.Stderr, "VEX preparation:", problem)
	}
	for _, warning := range prepared.Warnings {
		message := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(warning.Error())
		fmt.Fprintln(os.Stderr, "::warning::VEX preparation:", message)
	}
	fmt.Printf("Prepared %d OpenVEX document(s) and converted %d CSAF document(s) for Grype\n",
		prepared.OpenVEX, prepared.CSAF)
	if len(problems) > 0 {
		os.Exit(1)
	}
}
