// Command binscan prints the hashes the binscan library extracts from a file,
// one per line. It identifies nothing: matching hashes to components is done
// by a server that holds the mined data.
package main

import (
	"bytes"
	"debug/elf"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/scanoss/binscan/binfile"
	"github.com/scanoss/binscan/codesig"
	"github.com/scanoss/binscan/elfx"
	"github.com/scanoss/binscan/literals"
)

const usage = `usage:
  binscan codesig sign [-v] <file.a|file.o>     function hashes of a static library or object
  binscan codesig fingerprint [-v] <executable> function hashes of a linked ELF, stripped or not
  binscan strings [-tables] <elf|pe|macho>      hashes of the strings (and, with -tables, constant-table windows)
  binscan version                               versions of the hashing rules

Hashes are 16 hex digits. With -v, codesig also prints the shape hash,
instruction count and, when known, the function and object names.`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "binscan:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", usage)
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(out, "%s\n%s\n", codesig.Version, literals.Version)
		return nil
	case "codesig":
		if len(args) < 2 || (args[1] != "sign" && args[1] != "fingerprint") {
			return fmt.Errorf("%s", usage)
		}
		return cmdCodesig(args[1], args[2:], out)
	case "strings":
		return cmdStrings(args[1:], out)
	}
	return fmt.Errorf("unknown command %q\n%s", args[0], usage)
}

func cmdCodesig(mode string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	verbose := fs.Bool("v", false, "print shape hash, instruction count and names")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%s needs one file", mode)
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var fns []codesig.Func
	if mode == "sign" {
		fns, err = codesig.Sign(b)
	} else {
		fns, err = codesig.Fingerprint(bytes.NewReader(b))
	}
	if err != nil {
		return err
	}
	for _, fn := range fns {
		if !*verbose {
			fmt.Fprintf(out, "%016x\n", fn.Exact)
			continue
		}
		fmt.Fprintf(out, "%016x %016x %d %s %s\n", fn.Exact, fn.Shape, fn.Insns, fn.Name, fn.Object)
	}
	return nil
}

func cmdStrings(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("strings", flag.ContinueOnError)
	tables := fs.Bool("tables", false, "also print constant-table window hashes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("strings needs one file")
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if _, secs, err := binfile.Sections(raw); err == nil {
		for _, s := range binfile.Strings(secs) {
			fmt.Fprintf(out, "%016x\n", literals.Hash(s))
		}
		if *tables {
			for _, k := range binfile.TableKeys(secs) {
				fmt.Fprintf(out, "%016x\n", k)
			}
		}
		return nil
	} else if !errors.Is(err, binfile.ErrUnsupported) {
		return err
	}
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer f.Close()
	for _, s := range elfx.Strings(f, literals.MinLen) {
		fmt.Fprintf(out, "%016x\n", literals.Hash(s))
	}
	if *tables {
		for _, k := range literals.BinaryTableKeys(f) {
			fmt.Fprintf(out, "%016x\n", k)
		}
	}
	return nil
}
