# binscan

Client-side extraction for binary component identification. binscan reads
binaries, container images and packaged applications and turns them into
hashes and identity claims. It runs locally and sends nothing anywhere.

**It does not identify anything by itself.** Matching hashes to components and
versions is done server side, against data mined from a large source corpus.
This module only extracts and hashes, so that the worker that mines a library
and the client that scans a binary produce the same hashes.

## Packages

| Package | What it does |
|---|---|
| `codesig` | Signs x86-64 functions: `Sign` for static libraries and objects, `Fingerprint` for linked, even stripped, executables |
| `literals` | Extracts and hashes string literals and constant tables (`binsig-1`) |
| `elfx` | ELF linkage, strings, function ranges from `.eh_frame`, Rust crate paths |
| `gobin` | Go build info and function table |
| `jvm` | JVM class and jar reader (calls, identity from Maven metadata) |
| `dotnet` | .NET assembly and NuGet package reader |
| `unpack` | PyInstaller and Electron asar unpacking |
| `container` | Container image layers and OS package databases |
| `features` | The claim types the extractors return |

## Versioned hashes

Hashes are stable across releases of this module for a given rules version:

- `codesig.Version` is `codesig-1`
- `literals.Version` is `binsig-1`

Golden tests pin the hashes of small inputs. Any change to normalization or
hashing fails them and must come with a new version string.

`Fingerprint` signs a call or jump through a GOT slot, which `-fno-plt` builds
emit, as the direct call of a PLT build, the same as `Sign` already did for
objects. This stays `codesig-1`: `Sign`, and so mined data, is unchanged, and
linked code that calls through the PLT hashes as before.

## Command line

```
binscan codesig sign <file.a|file.o>       # one function hash per line
binscan codesig fingerprint <executable>   # one function hash per line
binscan strings [-tables] <elf>            # one string hash per line
binscan version
```

Hashes are 16 hex digits. `-v` on `codesig` adds the shape hash, instruction
count and names.

## Scope

Supported: x86-64 Linux ELF for code signatures. Out of scope here: indexes,
matching, scoring and any mined data.

## Development

```
go build ./... && go vet ./... && go test ./...
```

`codesig/testdata/tiny.c` documents how the small test inputs were built.

## License

MIT, see [LICENSE](LICENSE).
