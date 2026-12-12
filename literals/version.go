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

const libssh2Banner = "SSH-2.0-libssh2_"

// Consume the whole candidate before checking it. Otherwise a rejected suffix
// such as "-rc.2.1" can become a second version, or leave a plain release.
var (
	versionToken   = regexp.MustCompile(`[0-9]+\.[0-9]+[0-9A-Za-z.+_-]*`)
	versionRe      = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}(?:\.[0-9]{1,9}[a-z]{0,2})?$`)
	libssh2Version = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)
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
// per string are tried. A standalone libssh2 banner uses only its full prefix
// and requires three numeric fields.
// Only complete tokens qualify: two or three numeric parts, optionally
// followed on the patch by one or two lowercase letters (not rc or cr).
func VersionStrings(strs []string) []VersionString {
	var out []VersionString
	index := map[uint64]int{}
	add := func(prefix, version string) {
		if len(prefix) < MinLen {
			return
		}
		k := Hash(prefix)
		if i, ok := index[k]; ok {
			if out[i].Version != version {
				out[i].Version = "" // ambiguous even if one version repeats later
			}
			return
		}
		index[k] = len(out)
		out = append(out, VersionString{Hash: k, Version: version})
	}
	for _, s := range strs {
		// The protocol version and the library version form a single token
		// to versionToken. Don't split arbitrary tokens at underscores.
		if version, ok := strings.CutPrefix(s, libssh2Banner); ok {
			if libssh2Version.MatchString(version) {
				add(libssh2Banner, version)
			}
			continue
		}
		for _, loc := range versionToken.FindAllStringIndex(s, 3) {
			version := strings.TrimSuffix(s[loc[0]:loc[1]], ".")
			if !validVersionToken(s, version, loc[0], loc[1]) {
				continue
			}
			prefix := s[:loc[0]]
			add(prefix, version)
			add(strings.TrimRight(prefix, " -_/vV:"), version)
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
