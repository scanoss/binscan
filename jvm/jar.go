package jvm

import (
	"archive/zip"
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/scanoss/binscan/features"
)

// Archive is what one jar (and the jars nested in it) holds.
type Archive struct {
	Classes  []*Class
	Identity []features.Claim
}

// ReadJar parses every class in a jar, descending into nested jars
// (Spring Boot BOOT-INF/lib, shaded fat jars keep theirs flat).
func ReadJar(data []byte, name string) (*Archive, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("jvm: %s: %w", name, err)
	}
	a := &Archive{}
	for _, f := range zr.File {
		switch {
		case strings.HasSuffix(f.Name, ".class") && !strings.HasSuffix(f.Name, "module-info.class"):
			b, err := read(f)
			if err != nil {
				return nil, err
			}
			c, err := Parse(b)
			if err != nil {
				return nil, fmt.Errorf("jvm: %s!%s: %w", name, f.Name, err)
			}
			a.Classes = append(a.Classes, c)
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			b, err := read(f)
			if err != nil {
				return nil, err
			}
			if c, ok := pomClaim(b, name+"!"+f.Name); ok {
				a.Identity = append(a.Identity, c)
			}
		case strings.HasSuffix(f.Name, ".jar"):
			b, err := read(f)
			if err != nil {
				return nil, err
			}
			inner, err := ReadJar(b, name+"!"+f.Name)
			if err != nil {
				return nil, err
			}
			a.Classes = append(a.Classes, inner.Classes...)
			a.Identity = append(a.Identity, inner.Identity...)
		}
	}
	return a, nil
}

func read(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, 256<<20))
}

// pomClaim reads the groupId/artifactId/version Maven writes into every jar it
// builds (and that shading keeps for each bundled dependency).
func pomClaim(b []byte, where string) (features.Claim, bool) {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok && !strings.HasPrefix(k, "#") {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	g, art, v := kv["groupId"], kv["artifactId"], kv["version"]
	if g == "" || art == "" || v == "" {
		return features.Claim{}, false
	}
	return features.Claim{Via: "maven-pom-properties", Name: g + ":" + art, Version: v,
		PURL: fmt.Sprintf("pkg:maven/%s/%s@%s", g, art, v), Exact: true, Note: where}, true
}

// Key is the function key used by call-graph tools: pkg.(Class$Inner).name#arity.
func Key(class, method, desc string) string {
	pkg, simple := "", class
	if i := strings.LastIndexByte(class, '.'); i >= 0 {
		pkg, simple = class[:i], class[i+1:]
	}
	return fmt.Sprintf("%s.(%s).%s#%d", pkg, simple, method, len(Params(desc)))
}

// Synthetic reports compiler-generated methods a source parser has no name for.
func Synthetic(method string) bool {
	return strings.HasPrefix(method, "lambda$") || strings.HasPrefix(method, "access$") || strings.HasPrefix(method, "$deserializeLambda$")
}
