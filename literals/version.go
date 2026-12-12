package literals

import (
	"regexp"
	"strings"
)

// VersionString is a binary string made of a literal followed by a version
// number, as a compiler concatenates "(GNU FriBidi) " VERSION. Hash is the
// Hash of the literal before the number; Version is the unhashed token,
// including any patch letters.
type VersionString struct {
	Hash    uint64
	Version string
}

// Consume the whole candidate before checking it. Otherwise a rejected suffix
// such as "-rc.2.1" can become a second version, or leave a plain release.
var (
	versionToken = regexp.MustCompile(`[0-9]+\.[0-9]+[0-9A-Za-z.+_-]*`)
	versionRe    = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}(?:\.[0-9]{1,9}[a-z]{0,2})?$`)
)

func validVersionToken(s, token string, start, end int) bool {
	if len(token) > 64 || !versionRe.MatchString(token) {
		return false
	}
	if strings.HasSuffix(token, "rc") || strings.HasSuffix(token, "cr") {
		return false
	}
	if start > 0 && (s[start-1] == 'v' || s[start-1] == 'V') {
		start--
	}
	if start == 0 || !strings.ContainsRune(" \t\r\n-_/:(=[,\"'", rune(s[start-1])) {
		return false
	}
	return end == len(s) || strings.ContainsRune(" \t\r\n),;]\"'", rune(s[end]))
}

// VersionStrings returns, for each binary string, the candidate literals that
// precede a version number: the text before the number as is and with trailing
// separators (" -_/vV:") trimmed, each at least MinLen bytes. A server keeps
// only the candidates whose Hash it indexes. Each hash appears once in input
// order, or not at all if it has conflicting versions. Up to three candidates
// per string are tried.
// Only complete tokens qualify: two or three numeric parts, optionally
// followed on the patch by one or two lowercase letters (not rc or cr).
func VersionStrings(strs []string) []VersionString {
	var out []VersionString
	index := map[uint64]int{}
	for _, s := range strs {
		for _, loc := range versionToken.FindAllStringIndex(s, 3) {
			version := strings.TrimSuffix(s[loc[0]:loc[1]], ".")
			if !validVersionToken(s, version, loc[0], loc[1]) {
				continue
			}
			prefix := s[:loc[0]]
			for _, p := range []string{prefix, strings.TrimRight(prefix, " -_/vV:")} {
				if len(p) < MinLen {
					continue
				}
				k := Hash(p)
				if i, ok := index[k]; ok {
					if out[i].Version != version {
						out[i].Version = "" // ambiguous even if one version repeats later
					}
					continue
				}
				index[k] = len(out)
				out = append(out, VersionString{Hash: k, Version: version})
			}
		}
	}
	unique := out[:0]
	for _, v := range out {
		if v.Version != "" {
			unique = append(unique, v)
		}
	}
	return unique
}
