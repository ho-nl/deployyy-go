package nodeid

import (
	"regexp"
	"slices"
	"strings"
)

// The character class mirrors JavaScript \s alongside RE2's \s.
var pattern = regexp.MustCompile(`^gid://([a-z0-9][a-z0-9-]*)/([^/?#%\s\v\p{Z}\x{feff}]+)/([^?#%\s\v\p{Z}\x{feff}]+)$`)

// Format constructs a Relay global ID of the form gid://<namespace>/<kind>/<parts...>.
func Format(namespace, kind string, parts ...string) string {
	return "gid://" + namespace + "/" + kind + "/" + strings.Join(parts, "/")
}

// Parse validates a global ID against expectedNamespace and returns its kind and path segments.
func Parse(id, expectedNamespace string) (kind string, parts []string, ok bool) {
	match := pattern.FindStringSubmatch(id)
	if match == nil {
		return "", nil, false
	}
	if expectedNamespace != "" && match[1] != expectedNamespace {
		return "", nil, false
	}
	segments := strings.Split(match[3], "/")
	if len(segments) == 0 || slices.Contains(segments, "") || slices.Contains(segments, ".") || slices.Contains(segments, "..") {
		return "", nil, false
	}
	return match[2], segments, true
}

// Single parses a single-segment global ID matching expectedNamespace and expectedKind.
func Single(id, expectedNamespace, expectedKind string) (string, bool) {
	kind, parts, ok := Parse(id, expectedNamespace)
	if !ok || kind != expectedKind || len(parts) != 1 {
		return "", false
	}
	return parts[0], true
}
