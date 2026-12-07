package elfx

import (
	"regexp"
	"sort"
)

// Rust embeds the source path of every panic site, and a dependency's path is
// under the cargo registry: .../registry/src/index.crates.io-<hash>/<crate>-<version>/src/...
// That gives crate@version even in a stripped binary, for crates with panic sites.
var cargoPath = regexp.MustCompile(`registry/src/[^/]+/([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.+-]+)?)/`)

// RustCratePaths returns crate -> version from cargo registry paths in strings.
func RustCratePaths(strs []string) map[string]string {
	out := map[string]string{}
	for _, s := range strs {
		for _, m := range cargoPath.FindAllStringSubmatch(s, -1) {
			out[m[1]] = m[2]
		}
	}
	return out
}

// SortedKeys returns the keys of m in order.
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
