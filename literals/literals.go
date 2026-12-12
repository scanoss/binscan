// Package literals extracts and hashes what a binary and a component's source
// have in common: printable string literals and constant tables. A client sends
// hashes and optional version tokens; the literal-to-component map is server-side data.
//
// The output is versioned: Version names the extraction and hashing rules, and
// any change to them must bump it (the golden tests fail otherwise).
package literals

import (
	"crypto/sha256"
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
)

// Version names the extraction and hashing rules of this package: Hash, Runs,
// Extract, Tables, TableKeys and BinaryTableKeys.
const Version = "binsig-1"

// MinLen is the shortest string (bytes) hashed; shorter ones are too generic.
const MinLen = 8

// Hash is the first 8 bytes of SHA-256 of a string.
func Hash(s string) uint64 {
	sum := sha256.Sum256([]byte(s))
	return binary.BigEndian.Uint64(sum[:8])
}

var (
	lit      = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"`)
	adjacent = regexp.MustCompile(`"\s*\n?\s*"`) // "abc" "def" -> one literal
)

// assertions returns the stringified argument of each single-argument
// assert-like macro call (an identifier holding "assert", any case): #expr puts
// the expression text, whitespace collapsed, into the binary. It scans for
// "ssert" instead of a case-insensitive regexp, which costs most of Extract.
func assertions(src string) []string {
	var out []string
	for i := 0; i < len(src); {
		j := indexSsert(src[i:])
		if j < 0 {
			break
		}
		at := i + j
		i = at + 5
		if at == 0 || (src[at-1] != 'a' && src[at-1] != 'A') {
			continue
		}
		k := at + 5
		for k < len(src) && word(src[k]) {
			k++
		}
		for k < len(src) && (src[k] == ' ' || src[k] == '\t') {
			k++
		}
		if k >= len(src) || src[k] != '(' {
			continue
		}
		if expr, ok := plainArg(src, k+1); ok && len(expr) >= MinLen {
			out = append(out, expr)
		}
	}
	return out
}

func indexSsert(s string) int {
	a, b := strings.Index(s, "ssert"), strings.Index(s, "SSERT")
	if a < 0 || (b >= 0 && b < a) {
		return b
	}
	return a
}

func word(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// plainArg returns the argument starting at i when it is the only one and holds no string.
func plainArg(src string, i int) (string, bool) {
	depth := 1
	for k := i; k < len(src) && k < i+400; k++ {
		switch src[k] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return strings.Join(strings.Fields(src[i:k]), " "), true
			}
		case ',', ';', '"':
			if depth == 1 {
				return "", false
			}
		}
	}
	return "", false
}

// Extract returns the printable runs (>= MinLen) of every string literal, split
// where a binary's strings would split them (newlines and other control bytes).
func Extract(src string) []string {
	src = adjacent.ReplaceAllString(src, "")
	var out []string
	for _, q := range lit.FindAllString(src, -1) {
		s, err := strconv.Unquote(q)
		if err != nil {
			continue
		}
		out = append(out, Runs(s)...)
	}
	return append(out, assertions(src)...)
}

// Runs splits s into printable ASCII runs of at least MinLen bytes.
func Runs(s string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(s); i++ {
		ok := i < len(s) && (s[i] == '\t' || (s[i] >= 0x20 && s[i] < 0x7f))
		if ok {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= MinLen {
			out = append(out, s[start:i])
		}
		start = -1
	}
	return out
}
