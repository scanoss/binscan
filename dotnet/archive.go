package dotnet

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/scanoss/binscan/features"
)

// Archive is what one assembly or NuGet package holds.
type Archive struct {
	Assemblies []*Assembly
	Identity   []features.Claim
	Skipped    []string // PE files that are not managed assemblies
}

// Read parses a bare assembly or a .nupkg (a zip: the .nuspec gives the
// package identity, every lib/**/*.dll is parsed).
func Read(data []byte, name string) (*Archive, error) {
	ar := &Archive{}
	if !bytes.HasPrefix(data, []byte("PK")) {
		a, err := Parse(data, name)
		if err != nil {
			return nil, err
		}
		ar.add(a)
		return ar, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("dotnet: %s: %w", name, err)
	}
	for _, f := range zr.File {
		low := strings.ToLower(f.Name)
		switch {
		case strings.HasSuffix(low, ".nuspec") && !strings.Contains(f.Name, "/"):
			b, err := readZip(f)
			if err != nil {
				return nil, fmt.Errorf("dotnet: %s!%s: %w", name, f.Name, err)
			}
			if c, ok := nuspecClaim(b, name+"!"+f.Name); ok {
				ar.Identity = append(ar.Identity, c)
			}
		case strings.HasPrefix(low, "lib/") && strings.HasSuffix(low, ".dll"):
			b, err := readZip(f)
			if err != nil {
				return nil, fmt.Errorf("dotnet: %s!%s: %w", name, f.Name, err)
			}
			a, err := Parse(b, f.Name)
			if errors.Is(err, ErrNotManaged) {
				ar.Skipped = append(ar.Skipped, f.Name)
				continue
			}
			if err != nil {
				return nil, err
			}
			ar.add(a)
		}
	}
	return ar, nil
}

func (ar *Archive) add(a *Assembly) {
	ar.Assemblies = append(ar.Assemblies, a)
	note := a.Path
	if a.PublicKeyToken != "" {
		note += " publicKeyToken=" + a.PublicKeyToken
	}
	ar.Identity = append(ar.Identity, features.Claim{Via: "dotnet-assembly", Name: a.Name, Version: a.Version, Exact: true, Note: note})
	for _, r := range a.Refs {
		n := a.Path
		if r.PublicKeyToken != "" {
			n += " publicKeyToken=" + r.PublicKeyToken
		}
		ar.Identity = append(ar.Identity, features.Claim{Via: "dotnet-assemblyref", Name: r.Name, Version: r.Version, Exact: true, Note: n})
	}
}

func readZip(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, 256<<20))
}

func nuspecClaim(b []byte, where string) (features.Claim, bool) {
	var spec struct {
		ID      string `xml:"metadata>id"`
		Version string `xml:"metadata>version"`
	}
	if err := xml.Unmarshal(b, &spec); err != nil {
		return features.Claim{}, false
	}
	id, v := strings.TrimSpace(spec.ID), strings.TrimSpace(spec.Version)
	if id == "" || v == "" {
		return features.Claim{}, false
	}
	return features.Claim{Via: "nuspec", Name: id, Version: v, PURL: fmt.Sprintf("pkg:nuget/%s@%s", id, v), Exact: true, Note: where}, true
}

// Key is a graph-fragment style function key: namespace.(Type).name#arity,
// nested types written Outer+Inner.
func Key(owner, method string, params int) string {
	ns, simple := "", owner
	if i := strings.LastIndexByte(owner, '.'); i >= 0 && !strings.Contains(owner[i:], "+") {
		ns, simple = owner[:i], owner[i+1:]
	} else if j := strings.IndexByte(owner, '+'); j >= 0 {
		if i := strings.LastIndexByte(owner[:j], '.'); i >= 0 {
			ns, simple = owner[:i], owner[i+1:]
		}
	}
	return fmt.Sprintf("%s.(%s).%s#%d", ns, simple, method, params)
}
