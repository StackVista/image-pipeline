package grypevex

import "strings"

func imageRepository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return canonicalRepository(image)
}

func canonicalRepository(image string) string {
	first, rest, hasSlash := strings.Cut(image, "/")
	if first == "docker.io" || first == "index.docker.io" {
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
