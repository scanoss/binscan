// Package jvm reads what a compiled JVM artifact keeps: every call a method
// makes, with its exact owner and descriptor (the constant pool resolves it at
// compile time), the line it is on, and the constants loaded just before it.
// That is a call graph with no type inference, which a source parser has to
// infer.
package jvm

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

// Class is one parsed .class file.
type Class struct {
	Name       string // binary name with dots: io.x.Outer$Inner
	Super      string
	Interfaces []string
	SourceFile string
	Methods    []Method
}

// Method is one method and the calls its bytecode makes.
type Method struct {
	Name, Descriptor string
	Calls            []Call
	Strings          []string // every string constant the method loads
}

// Call is one invoke instruction.
type Call struct {
	Owner, Name, Descriptor string
	Kind                    string // virtual, special, static, interface, dynamic
	Line                    int    // from LineNumberTable; 0 when compiled with -g:none
	// Args are the constants pushed just before the call, by parameter
	// index; only parameters whose value is a compile-time constant are set.
	Args map[int]string
}

type cpEntry struct {
	tag  byte
	a, b uint16
	s    string
	n    int64
}

type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) need(n int) bool {
	if r.err == nil && r.off+n > len(r.b) {
		r.err = fmt.Errorf("jvm: truncated class at %d", r.off)
	}
	return r.err == nil
}
func (r *reader) u1() byte {
	if !r.need(1) {
		return 0
	}
	r.off++
	return r.b[r.off-1]
}
func (r *reader) u2() uint16 {
	if !r.need(2) {
		return 0
	}
	r.off += 2
	return binary.BigEndian.Uint16(r.b[r.off-2:])
}
func (r *reader) u4() uint32 {
	if !r.need(4) {
		return 0
	}
	r.off += 4
	return binary.BigEndian.Uint32(r.b[r.off-4:])
}
func (r *reader) bytes(n int) []byte {
	if !r.need(n) {
		return nil
	}
	r.off += n
	return r.b[r.off-n : r.off]
}

// Parse reads one class file.
func Parse(b []byte) (*Class, error) {
	r := &reader{b: b}
	if r.u4() != 0xCAFEBABE {
		return nil, fmt.Errorf("jvm: not a class file")
	}
	r.u2()
	r.u2() // minor, major
	n := int(r.u2())
	cp := make([]cpEntry, n)
	for i := 1; i < n && r.err == nil; i++ {
		e := cpEntry{tag: r.u1()}
		switch e.tag {
		case 1:
			e.s = decodeMUTF8(r.bytes(int(r.u2())))
		case 3:
			e.n = int64(int32(r.u4()))
		case 4:
			e.s = fmt.Sprint(math.Float32frombits(r.u4()))
		case 5:
			e.n = int64(uint64(r.u4())<<32 | uint64(r.u4()))
		case 6:
			e.s = fmt.Sprint(math.Float64frombits(uint64(r.u4())<<32 | uint64(r.u4())))
		case 7, 8, 16, 19, 20:
			e.a = r.u2()
		case 9, 10, 11, 12, 17, 18:
			e.a, e.b = r.u2(), r.u2()
		case 15:
			r.u1()
			e.a = r.u2()
		default:
			return nil, fmt.Errorf("jvm: constant pool tag %d at %d", e.tag, i)
		}
		cp[i] = e
		if e.tag == 5 || e.tag == 6 {
			i++ // 8-byte constants take two slots
		}
	}
	utf := func(i uint16) string {
		if int(i) < len(cp) {
			return cp[i].s
		}
		return ""
	}
	class := func(i uint16) string {
		if int(i) < len(cp) && cp[i].tag == 7 {
			return strings.ReplaceAll(utf(cp[i].a), "/", ".")
		}
		return ""
	}
	c := &Class{}
	r.u2() // access
	c.Name, c.Super = class(r.u2()), class(r.u2())
	for k := int(r.u2()); k > 0; k-- {
		c.Interfaces = append(c.Interfaces, class(r.u2()))
	}
	skipMembers := func() {
		for k := int(r.u2()); k > 0 && r.err == nil; k-- {
			r.u2()
			r.u2()
			r.u2()
			for a := int(r.u2()); a > 0 && r.err == nil; a-- {
				r.u2()
				r.bytes(int(r.u4()))
			}
		}
	}
	skipMembers() // fields
	for k := int(r.u2()); k > 0 && r.err == nil; k-- {
		r.u2()
		m := Method{Name: utf(r.u2()), Descriptor: utf(r.u2())}
		for a := int(r.u2()); a > 0 && r.err == nil; a-- {
			name, body := utf(r.u2()), r.bytes(int(r.u4()))
			if name == "Code" {
				m.Calls, m.Strings = code(body, cp, utf, class)
			}
		}
		c.Methods = append(c.Methods, m)
	}
	for a := int(r.u2()); a > 0 && r.err == nil; a-- {
		name, body := utf(r.u2()), r.bytes(int(r.u4()))
		if name == "SourceFile" && len(body) == 2 {
			c.SourceFile = utf(binary.BigEndian.Uint16(body))
		}
	}
	return c, r.err
}

// code walks one Code attribute: max_stack, max_locals, code, exception
// table, then attributes (LineNumberTable maps bytecode offsets to lines).
func code(body []byte, cp []cpEntry, utf func(uint16) string, class func(uint16) string) ([]Call, []string) {
	r := &reader{b: body}
	r.u2()
	r.u2()
	bc := r.bytes(int(r.u4()))
	r.bytes(int(r.u2()) * 8)
	type ln struct{ pc, line int }
	var lines []ln
	for a := int(r.u2()); a > 0 && r.err == nil; a-- {
		name, ab := utf(r.u2()), r.bytes(int(r.u4()))
		if name == "LineNumberTable" && len(ab) >= 2 {
			k := int(binary.BigEndian.Uint16(ab))
			for i := 0; i < k && 2+4*i+4 <= len(ab); i++ {
				lines = append(lines, ln{int(binary.BigEndian.Uint16(ab[2+4*i:])), int(binary.BigEndian.Uint16(ab[4+4*i:]))})
			}
		}
	}
	lineAt := func(pc int) int {
		best, bestPC := 0, -1
		for _, l := range lines {
			if l.pc <= pc && l.pc > bestPC {
				best, bestPC = l.line, l.pc
			}
		}
		return best
	}
	constant := func(i uint16) (string, bool) {
		if int(i) >= len(cp) {
			return "", false
		}
		switch e := cp[i]; e.tag {
		case 8:
			return fmt.Sprintf("%q", utf(e.a)), true
		case 3, 5:
			return fmt.Sprint(e.n), true
		case 4, 6:
			return e.s, true
		}
		return "", false
	}
	var calls []Call
	var strs []string
	var stack []string // constants pushed since the last call; "" for anything else
	push := func(v string) { stack = append(stack, v) }
	for pc := 0; pc < len(bc); {
		op := bc[pc]
		size := opSize(bc, pc)
		if size <= 0 || pc+size > len(bc) {
			break
		}
		switch {
		case op >= 0x02 && op <= 0x08: // iconst_m1..iconst_5
			push(fmt.Sprint(int(op) - 3))
		case op == 0x10: // bipush
			push(fmt.Sprint(int8(bc[pc+1])))
		case op == 0x11: // sipush
			push(fmt.Sprint(int16(binary.BigEndian.Uint16(bc[pc+1:]))))
		case op == 0x12, op == 0x13, op == 0x14: // ldc, ldc_w, ldc2_w
			i := uint16(bc[pc+1])
			if op != 0x12 {
				i = binary.BigEndian.Uint16(bc[pc+1:])
			}
			v, _ := constant(i)
			if int(i) < len(cp) && cp[i].tag == 8 {
				strs = append(strs, utf(cp[i].a))
			}
			push(v)
		case op >= 0xb6 && op <= 0xba: // invokevirtual..invokedynamic
			i := binary.BigEndian.Uint16(bc[pc+1:])
			if int(i) >= len(cp) {
				break
			}
			ref := cp[i]
			c := Call{Kind: [...]string{"virtual", "special", "static", "interface", "dynamic"}[op-0xb6], Line: lineAt(pc)}
			nt := cp[ref.b]
			if op == 0xba {
				c.Owner = "<indy>"
			} else {
				c.Owner = class(ref.a)
			}
			c.Name, c.Descriptor = utf(nt.a), utf(nt.b)
			if n := len(Params(c.Descriptor)); n > 0 && len(stack) >= n {
				for j, v := range stack[len(stack)-n:] {
					if v != "" {
						if c.Args == nil {
							c.Args = map[int]string{}
						}
						c.Args[j] = v
					}
				}
			}
			calls = append(calls, c)
			stack = stack[:0]
		case op == 0xb4, op == 0xc0, op == 0xbe: // getfield, checkcast, arraylength: replace the top
			if len(stack) > 0 {
				stack[len(stack)-1] = ""
			}
		default:
			push("")
		}
		pc += size
	}
	return calls, strs
}

// Params returns the parameter types of a method descriptor, in Java syntax.
func Params(desc string) []string {
	var out []string
	i := strings.IndexByte(desc, '(') + 1
	if i <= 0 {
		return nil
	}
	for i < len(desc) && desc[i] != ')' {
		dims := 0
		for desc[i] == '[' {
			dims++
			i++
		}
		var t string
		if desc[i] == 'L' {
			j := strings.IndexByte(desc[i:], ';')
			if j < 0 {
				return out
			}
			t = strings.ReplaceAll(desc[i+1:i+j], "/", ".")
			i += j + 1
		} else {
			t = map[byte]string{'B': "byte", 'C': "char", 'D': "double", 'F': "float", 'I': "int", 'J': "long", 'S': "short", 'Z': "boolean"}[desc[i]]
			i++
		}
		out = append(out, t+strings.Repeat("[]", dims))
	}
	return out
}

// opSize returns the length of the instruction at pc.
func opSize(bc []byte, pc int) int {
	op := bc[pc]
	switch {
	case op == 0xaa: // tableswitch
		p := pc + 1 + (3-pc%4)%4 + 1
		if p+12 > len(bc) {
			return -1
		}
		lo, hi := int32(binary.BigEndian.Uint32(bc[p+4:])), int32(binary.BigEndian.Uint32(bc[p+8:]))
		return p - pc + 12 + 4*int(hi-lo+1)
	case op == 0xab: // lookupswitch
		p := pc + 1 + (3-pc%4)%4 + 1
		if p+8 > len(bc) {
			return -1
		}
		return p - pc + 8 + 8*int(binary.BigEndian.Uint32(bc[p+4:]))
	case op == 0xc4: // wide
		if pc+1 < len(bc) && bc[pc+1] == 0x84 {
			return 6
		}
		return 4
	}
	return int(sizes[op])
}

// sizes holds each fixed-length opcode's length (0: invalid).
var sizes = func() [256]byte {
	var s [256]byte
	for i := 0x00; i <= 0xca; i++ {
		s[i] = 1
	}
	for _, op := range []int{0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3a, 0xa9, 0xbc} {
		s[op] = 2
	}
	for _, op := range []int{0x11, 0x13, 0x14, 0x84, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xbb, 0xbd, 0xc0, 0xc1, 0xc6, 0xc7} {
		s[op] = 3
	}
	for op := 0x99; op <= 0xa8; op++ {
		s[op] = 3
	}
	s[0xc5] = 4
	s[0xb9], s[0xba], s[0xc8], s[0xc9] = 5, 5, 5, 5
	return s
}()

func decodeMUTF8(b []byte) string {
	// Modified UTF-8 differs from UTF-8 only for NUL and supplementary
	// characters; both are rare in names and crypto constants.
	return string(b)
}
