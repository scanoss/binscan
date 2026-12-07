package literals

import (
	"regexp"
	"strings"
)

// VersionString is a binary string made of a literal followed by a version
// number, as a compiler concatenates "(GNU FriBidi) " VERSION. Hash is the
// Hash of the literal before the number; Version is the number.
type VersionString struct {
	Hash    uint64
	Version string
}

var versionRe = regexp.MustCompile(`[0-9]+\.[0-9]+(?:\.[0-9]+)*`)

// VersionStrings returns, for each binary string, the candidate literals that
// precede a version number: the text before the number as is and with trailing
// separators (" -_/vV:") trimmed, each at least MinLen bytes. A server keeps
// only the candidates whose Hash it indexes. Each Hash appears once, with the
// first version found after it; up to three numbers per string are tried.
func VersionStrings(strs []string) []VersionString {
	var out []VersionString
	seen := map[uint64]bool{}
	for _, s := range strs {
		for _, loc := range versionRe.FindAllStringIndex(s, 3) {
			if loc[0] == 0 || (loc[1] < len(s) && s[loc[1]] >= '0' && s[loc[1]] <= '9') {
				continue
			}
			prefix := s[:loc[0]]
			for _, p := range []string{prefix, strings.TrimRight(prefix, " -_/vV:")} {
				if len(p) < MinLen {
					continue
				}
				k := Hash(p)
				if seen[k] {
					continue
				}
				seen[k] = true
				out = append(out, VersionString{Hash: k, Version: s[loc[0]:loc[1]]})
			}
		}
	}
	return out
}
