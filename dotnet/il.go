package dotnet

import (
	"encoding/binary"
	"fmt"
	"math"
)

// opInfo is one opcode's operand length and its simple stack effect; a
// negative operand marks an opcode that does not exist.
type opInfo struct {
	operand   int8
	pop, push int8
	jump      bool // unconditional transfer: the next instruction is unreachable by fall-through
}

var (
	oneByte [256]opInfo
	twoByte [256]opInfo
)

func init() {
	for i := range oneByte {
		oneByte[i].operand = -1
		twoByte[i].operand = -1
	}
	set := func(t *[256]opInfo, from, to int, operand, pop, push int8) {
		for i := from; i <= to; i++ {
			t[i] = opInfo{operand: operand, pop: pop, push: push}
		}
	}
	jmp := func(op int, operand int8) { oneByte[op] = opInfo{operand: operand, jump: true} }
	set(&oneByte, 0x00, 0x01, 0, 0, 0)
	set(&oneByte, 0x02, 0x09, 0, 0, 1) // ldarg.0-3, ldloc.0-3
	set(&oneByte, 0x0A, 0x0D, 0, 1, 0) // stloc.0-3
	set(&oneByte, 0x0E, 0x0F, 1, 0, 1) // ldarg.s, ldarga.s
	set(&oneByte, 0x10, 0x10, 1, 1, 0) // starg.s
	set(&oneByte, 0x11, 0x12, 1, 0, 1) // ldloc.s, ldloca.s
	set(&oneByte, 0x13, 0x13, 1, 1, 0) // stloc.s
	set(&oneByte, 0x14, 0x1E, 0, 0, 1) // ldnull, ldc.i4.m1..8
	set(&oneByte, 0x1F, 0x1F, 1, 0, 1) // ldc.i4.s
	set(&oneByte, 0x20, 0x20, 4, 0, 1) // ldc.i4
	set(&oneByte, 0x21, 0x21, 8, 0, 1) // ldc.i8
	set(&oneByte, 0x22, 0x22, 4, 0, 1) // ldc.r4
	set(&oneByte, 0x23, 0x23, 8, 0, 1) // ldc.r8
	set(&oneByte, 0x25, 0x25, 0, 1, 2) // dup
	set(&oneByte, 0x26, 0x26, 0, 1, 0) // pop
	jmp(0x27, 4)                       // jmp
	set(&oneByte, 0x28, 0x29, 4, 0, 0) // call, calli (handled by the walker)
	jmp(0x2A, 0)                       // ret
	jmp(0x2B, 1)                       // br.s
	set(&oneByte, 0x2C, 0x2D, 1, 1, 0) // brfalse.s, brtrue.s
	set(&oneByte, 0x2E, 0x37, 1, 2, 0) // beq.s .. blt.un.s
	jmp(0x38, 4)                       // br
	set(&oneByte, 0x39, 0x3A, 4, 1, 0) // brfalse, brtrue
	set(&oneByte, 0x3B, 0x44, 4, 2, 0) // beq .. blt.un
	set(&oneByte, 0x45, 0x45, 4, 1, 0) // switch (the table follows)
	set(&oneByte, 0x46, 0x50, 0, 1, 1) // ldind.*
	set(&oneByte, 0x51, 0x57, 0, 2, 0) // stind.*
	set(&oneByte, 0x58, 0x64, 0, 2, 1) // add .. shr.un
	set(&oneByte, 0x65, 0x6E, 0, 1, 1) // neg, not, conv.*
	set(&oneByte, 0x6F, 0x6F, 4, 0, 0) // callvirt
	set(&oneByte, 0x70, 0x70, 4, 2, 0) // cpobj
	set(&oneByte, 0x71, 0x71, 4, 1, 1) // ldobj
	set(&oneByte, 0x72, 0x72, 4, 0, 1) // ldstr
	set(&oneByte, 0x73, 0x73, 4, 0, 0) // newobj
	set(&oneByte, 0x74, 0x75, 4, 1, 1) // castclass, isinst
	set(&oneByte, 0x76, 0x76, 0, 1, 1) // conv.r.un
	set(&oneByte, 0x79, 0x79, 4, 1, 1) // unbox
	jmp(0x7A, 0)                       // throw
	set(&oneByte, 0x7B, 0x7C, 4, 1, 1) // ldfld, ldflda
	set(&oneByte, 0x7D, 0x7D, 4, 2, 0) // stfld
	set(&oneByte, 0x7E, 0x7F, 4, 0, 1) // ldsfld, ldsflda
	set(&oneByte, 0x80, 0x80, 4, 1, 0) // stsfld
	set(&oneByte, 0x81, 0x81, 4, 2, 0) // stobj
	set(&oneByte, 0x82, 0x8B, 0, 1, 1) // conv.ovf.*.un
	set(&oneByte, 0x8C, 0x8D, 4, 1, 1) // box, newarr
	set(&oneByte, 0x8E, 0x8E, 0, 1, 1) // ldlen
	set(&oneByte, 0x8F, 0x8F, 4, 2, 1) // ldelema
	set(&oneByte, 0x90, 0x9A, 0, 2, 1) // ldelem.*
	set(&oneByte, 0x9B, 0xA2, 0, 3, 0) // stelem.*
	set(&oneByte, 0xA3, 0xA3, 4, 2, 1) // ldelem
	set(&oneByte, 0xA4, 0xA4, 4, 3, 0) // stelem
	set(&oneByte, 0xA5, 0xA5, 4, 1, 1) // unbox.any
	set(&oneByte, 0xB3, 0xBA, 0, 1, 1) // conv.ovf.*
	set(&oneByte, 0xC2, 0xC2, 4, 1, 1) // refanyval
	set(&oneByte, 0xC3, 0xC3, 0, 1, 1) // ckfinite
	set(&oneByte, 0xC6, 0xC6, 4, 1, 1) // mkrefany
	set(&oneByte, 0xD0, 0xD0, 4, 0, 1) // ldtoken
	set(&oneByte, 0xD1, 0xD5, 0, 1, 1) // conv.u2 .. conv.ovf.u
	set(&oneByte, 0xD6, 0xDB, 0, 2, 1) // add.ovf .. sub.ovf.un
	jmp(0xDC, 0)                       // endfinally
	jmp(0xDD, 4)                       // leave
	jmp(0xDE, 1)                       // leave.s
	set(&oneByte, 0xDF, 0xDF, 0, 2, 0) // stind.i
	set(&oneByte, 0xE0, 0xE0, 0, 1, 1) // conv.u

	set(&twoByte, 0x00, 0x00, 0, 0, 1) // arglist
	set(&twoByte, 0x01, 0x05, 0, 2, 1) // ceq, cgt, cgt.un, clt, clt.un
	set(&twoByte, 0x06, 0x06, 4, 0, 1) // ldftn
	set(&twoByte, 0x07, 0x07, 4, 1, 1) // ldvirtftn
	set(&twoByte, 0x09, 0x0A, 2, 0, 1) // ldarg, ldarga
	set(&twoByte, 0x0B, 0x0B, 2, 1, 0) // starg
	set(&twoByte, 0x0C, 0x0D, 2, 0, 1) // ldloc, ldloca
	set(&twoByte, 0x0E, 0x0E, 2, 1, 0) // stloc
	set(&twoByte, 0x0F, 0x0F, 0, 1, 1) // localloc
	twoByte[0x11] = opInfo{jump: true} // endfilter
	set(&twoByte, 0x12, 0x12, 1, 0, 0) // unaligned.
	set(&twoByte, 0x13, 0x14, 0, 0, 0) // volatile., tail.
	set(&twoByte, 0x15, 0x15, 4, 1, 0) // initobj
	set(&twoByte, 0x16, 0x16, 4, 0, 0) // constrained.
	set(&twoByte, 0x17, 0x18, 0, 3, 0) // cpblk, initblk
	set(&twoByte, 0x19, 0x19, 1, 0, 0) // no.
	twoByte[0x1A] = opInfo{jump: true} // rethrow
	set(&twoByte, 0x1C, 0x1C, 4, 0, 1) // sizeof
	set(&twoByte, 0x1D, 0x1D, 0, 1, 1) // refanytype
	set(&twoByte, 0x1E, 0x1E, 0, 0, 0) // readonly.
}

// instr is one decoded instruction header.
type instr struct {
	op      int // 0x100|second byte for the 0xFE prefix
	info    opInfo
	operand int // offset of the operand
	size    int
}

// decode reads the instruction at pc; ok is false for an invalid or truncated one.
func decode(code []byte, pc int) (in instr, ok bool) {
	in.op = int(code[pc])
	in.info = oneByte[code[pc]]
	in.operand = pc + 1
	if code[pc] == 0xFE {
		if pc+1 >= len(code) {
			return in, false
		}
		in.op = 0x100 | int(code[pc+1])
		in.info = twoByte[code[pc+1]]
		in.operand = pc + 2
	}
	if in.info.operand < 0 {
		return in, false
	}
	in.size = in.operand - pc + int(in.info.operand)
	if in.op == 0x45 { // switch: count, then count 4-byte relative targets
		if in.operand+4 > len(code) {
			return in, false
		}
		in.size += 4 * int(binary.LittleEndian.Uint32(code[in.operand:]))
	}
	if in.size < 0 || pc+in.size > len(code) {
		return in, false
	}
	return in, true
}

// branchTargets lists the offsets some branch jumps to, where the operand
// stack no longer follows the linear order.
func branchTargets(code []byte) map[int]bool {
	t := map[int]bool{}
	for pc := 0; pc < len(code); {
		in, ok := decode(code, pc)
		if !ok {
			break
		}
		end := pc + in.size
		switch {
		case in.op == 0x45:
			n := int(binary.LittleEndian.Uint32(code[in.operand:]))
			base := in.operand + 4
			for i := 0; i < n; i++ {
				t[end+int(int32(binary.LittleEndian.Uint32(code[base+4*i:])))] = true
			}
		case in.op >= 0x2B && in.op <= 0x37 || in.op == 0xDE:
			t[end+int(int8(code[in.operand]))] = true
		case in.op >= 0x38 && in.op <= 0x44 || in.op == 0xDD:
			t[end+int(int32(binary.LittleEndian.Uint32(code[in.operand:])))] = true
		}
		pc = end
	}
	return t
}

// stack models the evaluation stack just well enough to find constants
// pushed right before a call; "" stands for any non-constant value.
type stack []string

func (s *stack) push(v string) { *s = append(*s, v) }
func (s *stack) pop(n int) {
	if n >= len(*s) {
		*s = (*s)[:0]
		return
	}
	*s = (*s)[:len(*s)-n]
}
func (s *stack) blank() {
	for i := range *s {
		(*s)[i] = ""
	}
}

var callKinds = map[int]string{0x28: "call", 0x6F: "callvirt", 0x73: "newobj", 0x106: "ldftn", 0x107: "ldvirtftn"}

// walk decodes one method body.
func (w *walker) walk(code []byte) ([]Call, []string) {
	targets := branchTargets(code)
	var calls []Call
	var strs []string
	var st stack
	for pc := 0; pc < len(code); {
		in, ok := decode(code, pc)
		if !ok {
			break
		}
		if targets[pc] {
			st.blank()
		}
		operand := func() int { return int(binary.LittleEndian.Uint32(code[in.operand:])) }
		switch op := in.op; {
		case op >= 0x15 && op <= 0x1E:
			st.push(fmt.Sprint(op - 0x16))
		case op == 0x14:
			st.push("null")
		case op == 0x1F:
			st.push(fmt.Sprint(int8(code[in.operand])))
		case op == 0x20:
			st.push(fmt.Sprint(int32(operand())))
		case op == 0x21:
			st.push(fmt.Sprint(int64(binary.LittleEndian.Uint64(code[in.operand:]))))
		case op == 0x22:
			st.push(fmt.Sprint(math.Float32frombits(uint32(operand()))))
		case op == 0x23:
			st.push(fmt.Sprint(math.Float64frombits(binary.LittleEndian.Uint64(code[in.operand:]))))
		case op == 0x25:
			if len(st) == 0 {
				st.push("")
			} else {
				st.push(st[len(st)-1])
			}
		case op == 0x72:
			s, ok := w.m.userString(operand() & 0xFFFFFF)
			if ok {
				strs = append(strs, s)
				st.push(fmt.Sprintf("%q", s))
			} else {
				st.push("")
			}
		case callKinds[op] != "":
			tok := operand()
			t := w.resolve(tok)
			c := Call{Kind: callKinds[op], Offset: pc}
			if t == nil {
				st = st[:0]
				break
			}
			c.Owner, c.OwnerAssembly, c.Name = t.owner, t.asm, t.name
			c.Params, c.Instance, c.TypeArgs = t.sig.Params, t.sig.HasThis, t.typeArgs
			switch op {
			case 0x106:
				st.push("")
			case 0x107:
				st.pop(1)
				st.push("")
			default:
				if n := t.sig.Params; n > 0 {
					for j := 0; j < n; j++ {
						if i := len(st) - n + j; i >= 0 && st[i] != "" {
							if c.Args == nil {
								c.Args = map[int]string{}
							}
							c.Args[j] = st[i]
						}
					}
				}
				pops := t.sig.Params
				if t.sig.HasThis && op != 0x73 {
					pops++
				}
				st.pop(pops)
				if op == 0x73 || !t.sig.Void {
					st.push("")
				}
			}
			calls = append(calls, c)
		case in.info.jump:
			st = st[:0]
		case op == 0x29: // calli: the target is on the stack, the signature is a StandAloneSig
			st = st[:0]
		default:
			st.pop(int(in.info.pop))
			for i := 0; i < int(in.info.push); i++ {
				st.push("")
			}
		}
		pc += in.size
	}
	return calls, strs
}
