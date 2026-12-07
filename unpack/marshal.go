package unpack

import (
	"encoding/binary"
	"fmt"
	"math"
)

// Dict is a marshalled dict, kept as ordered key/value pairs.
type Dict [][2]any

const maxMarshalDepth = 64

type marshalReader struct {
	b    []byte
	pos  int
	refs []any
}

// ReadMarshal decodes one Python marshal value. It supports the types a
// PYZ table of contents uses: None, bools, ints, strings, bytes, tuples,
// lists, dicts, floats and back-references. Anything else is an error.
func ReadMarshal(b []byte) (any, error) {
	r := &marshalReader{b: b}
	v, err := r.value(0)
	if err != nil {
		return nil, fmt.Errorf("unpack: marshal: %w", err)
	}
	return v, nil
}

func (r *marshalReader) need(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, fmt.Errorf("truncated at offset %d", r.pos)
	}
	s := r.b[r.pos : r.pos+n]
	r.pos += n
	return s, nil
}

func (r *marshalReader) i32() (int32, error) {
	s, err := r.need(4)
	if err != nil {
		return 0, err
	}
	return int32(binary.LittleEndian.Uint32(s)), nil
}

func (r *marshalReader) value(depth int) (any, error) {
	if depth > maxMarshalDepth {
		return nil, fmt.Errorf("nesting too deep")
	}
	c, err := r.need(1)
	if err != nil {
		return nil, err
	}
	code := c[0]
	flag := code&0x80 != 0
	code &^= 0x80
	slot := -1
	reserve := func() {
		if flag {
			slot = len(r.refs)
			r.refs = append(r.refs, nil)
		}
	}
	finish := func(v any) any {
		if flag {
			if slot < 0 {
				r.refs = append(r.refs, v)
			} else {
				r.refs[slot] = v
			}
		}
		return v
	}
	switch code {
	case '0':
		return nil, errNull
	case 'N':
		return finish(nil), nil
	case 'T':
		return finish(true), nil
	case 'F':
		return finish(false), nil
	case 'i':
		n, err := r.i32()
		return finish(int64(n)), err
	case 'I':
		s, err := r.need(8)
		if err != nil {
			return nil, err
		}
		return finish(int64(binary.LittleEndian.Uint64(s))), nil
	case 'l':
		n, err := r.i32()
		if err != nil {
			return nil, err
		}
		cnt := int(n)
		neg := cnt < 0
		if neg {
			cnt = -cnt
		}
		if cnt > 4 {
			return nil, fmt.Errorf("long of %d digits not supported", cnt)
		}
		var v int64
		for i := 0; i < cnt; i++ {
			s, err := r.need(2)
			if err != nil {
				return nil, err
			}
			v |= int64(binary.LittleEndian.Uint16(s)) << (15 * uint(i))
		}
		if neg {
			v = -v
		}
		return finish(v), nil
	case 'g':
		s, err := r.need(8)
		if err != nil {
			return nil, err
		}
		return finish(math.Float64frombits(binary.LittleEndian.Uint64(s))), nil
	case 's':
		n, err := r.i32()
		if err != nil {
			return nil, err
		}
		s, err := r.need(int(n))
		if err != nil {
			return nil, err
		}
		return finish(append([]byte(nil), s...)), nil
	case 'u', 't', 'a', 'A':
		n, err := r.i32()
		if err != nil {
			return nil, err
		}
		return r.str(int(n), finish)
	case 'z', 'Z':
		n, err := r.need(1)
		if err != nil {
			return nil, err
		}
		return r.str(int(n[0]), finish)
	case '(', ')', '[':
		var n int
		if code == ')' {
			c, err := r.need(1)
			if err != nil {
				return nil, err
			}
			n = int(c[0])
		} else {
			m, err := r.i32()
			if err != nil {
				return nil, err
			}
			n = int(m)
		}
		if n < 0 || n > len(r.b) {
			return nil, fmt.Errorf("bad length %d", n)
		}
		reserve()
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return finish(out), nil
	case '{':
		reserve()
		var d Dict
		for {
			k, err := r.value(depth + 1)
			if err == errNull {
				break
			}
			if err != nil {
				return nil, err
			}
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			d = append(d, [2]any{k, v})
		}
		return finish(d), nil
	case 'r':
		n, err := r.i32()
		if err != nil {
			return nil, err
		}
		if n < 0 || int(n) >= len(r.refs) {
			return nil, fmt.Errorf("bad reference %d", n)
		}
		return r.refs[n], nil
	}
	return nil, fmt.Errorf("unsupported type code %q", code)
}

var errNull = fmt.Errorf("null")

func (r *marshalReader) str(n int, finish func(any) any) (any, error) {
	s, err := r.need(n)
	if err != nil {
		return nil, err
	}
	return finish(string(s)), nil
}
