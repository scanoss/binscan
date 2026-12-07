package dotnet

import (
	"crypto/sha1" // #nosec G505 -- the public key token is defined as a SHA-1 suffix.
	"encoding/hex"
	"fmt"
)

// AssemblyRef is one entry of the AssemblyRef table: a dependency by assembly
// name and assembly version (not the NuGet package version).
type AssemblyRef struct {
	Name, Version, PublicKeyToken string
}

// Assembly is one parsed managed assembly.
type Assembly struct {
	Path           string // inside the package, or the file name
	Name, Version  string
	PublicKeyToken string
	Culture        string
	Runtime        string // metadata version string, e.g. v4.0.30319
	Types          int
	Refs           []AssemblyRef
	Methods        []Method
}

// Method is one method with a body and the calls its IL makes.
type Method struct {
	Type    string // namespace.Type; nested types as Outer+Inner
	Name    string
	Params  int
	Calls   []Call
	Strings []string // every string literal the method loads
}

// Call is one call, callvirt, newobj, ldftn or ldvirtftn instruction.
type Call struct {
	Owner         string // namespace.Type; nested types as Outer+Inner
	OwnerAssembly string // assembly the owner type lives in; empty for a module scope
	Name          string
	Params        int // from the signature blob, excluding this
	Instance      bool
	TypeArgs      int    // generic arguments of a MethodSpec call
	Kind          string // call, callvirt, newobj, ldftn, ldvirtftn
	Offset        int    // IL offset in the method body
	Line          int    // 0: no portable PDB is read
	// Args are the constants pushed just before the call, by parameter
	// index; only parameters whose value is a compile-time constant are set.
	Args map[int]string
}

// Parse reads one managed assembly.
func Parse(data []byte, path string) (a *Assembly, err error) {
	defer func() {
		if r := recover(); r != nil {
			a, err = nil, fmt.Errorf("dotnet: %s: malformed metadata: %v", path, r)
		}
	}()
	m, err := openMeta(data)
	if err != nil {
		return nil, fmt.Errorf("dotnet: %s: %w", path, err)
	}
	a = &Assembly{Path: path, Runtime: m.version, Types: m.rows[tTypeDef]}
	if m.rows[tAssembly] > 0 {
		a.Name = m.str(m.val(tAssembly, 1, 7))
		a.Culture = m.str(m.val(tAssembly, 1, 8))
		a.Version = fmt.Sprintf("%d.%d.%d.%d", m.val(tAssembly, 1, 1), m.val(tAssembly, 1, 2), m.val(tAssembly, 1, 3), m.val(tAssembly, 1, 4))
		a.PublicKeyToken = keyToken(m.blobAt(m.val(tAssembly, 1, 6)), true)
	}
	for r := 1; r <= m.rows[tAssemblyRef]; r++ {
		a.Refs = append(a.Refs, AssemblyRef{
			Name:           m.str(m.val(tAssemblyRef, r, 6)),
			Version:        fmt.Sprintf("%d.%d.%d.%d", m.val(tAssemblyRef, r, 0), m.val(tAssemblyRef, r, 1), m.val(tAssemblyRef, r, 2), m.val(tAssemblyRef, r, 3)),
			PublicKeyToken: keyToken(m.blobAt(m.val(tAssemblyRef, r, 5)), m.val(tAssemblyRef, r, 4)&1 != 0),
		})
	}
	w := &walker{m: m, asmName: a.Name, memo: map[int]*target{}}
	w.indexNesting()
	for t := 1; t <= m.rows[tTypeDef]; t++ {
		first := m.val(tTypeDef, t, 5)
		last := m.rows[tMethodDef] + 1
		if t < m.rows[tTypeDef] {
			last = m.val(tTypeDef, t+1, 5)
		}
		typeName := w.typeDefName(t, 0)
		for md := first; md < last && md <= m.rows[tMethodDef]; md++ {
			rva := m.val(tMethodDef, md, 0)
			if rva == 0 {
				continue
			}
			sig, _ := parseMethodSig(m.blobAt(m.val(tMethodDef, md, 4)))
			meth := Method{Type: typeName, Name: m.str(m.val(tMethodDef, md, 3)), Params: sig.Params}
			if code := m.methodCode(rva); code != nil {
				meth.Calls, meth.Strings = w.walk(code)
			}
			a.Methods = append(a.Methods, meth)
		}
	}
	return a, nil
}

// keyToken returns the 8-byte public key token as hex: the blob itself when
// it already is a token, else the reversed last 8 bytes of the key's SHA-1.
func keyToken(b []byte, fullKey bool) string {
	if len(b) == 0 {
		return ""
	}
	if !fullKey {
		return hex.EncodeToString(b)
	}
	h := sha1.Sum(b) // #nosec G401 -- defined by ECMA-335 II.6.2.1.3.
	var t [8]byte
	for i := range t {
		t[i] = h[19-i]
	}
	return hex.EncodeToString(t[:])
}

// methodCode returns the IL bytes of the method body at rva (tiny or fat header).
func (m *meta) methodCode(rva int) []byte {
	off, ok := m.rvaToOff(rva)
	if !ok {
		return nil
	}
	b := m.file[off:]
	switch b[0] & 3 {
	case 2:
		n := int(b[0] >> 2)
		if 1+n > len(b) {
			return nil
		}
		return b[1 : 1+n]
	case 3:
		if len(b) < 12 {
			return nil
		}
		hdr := int(b[1]>>4) * 4
		n := le32(b, 4)
		if hdr < 12 || hdr+n > len(b) || n < 0 {
			return nil
		}
		return b[hdr : hdr+n]
	}
	return nil
}
