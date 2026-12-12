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
| `binfile` | Data sections of Windows PE and macOS Mach-O (fat too) files, so their strings and tables hash like an ELF's |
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

Golden tests pin the hashes of small inputs. The version names what workers
store: the output of `Sign` for `codesig` and of the extractors for
`literals`. A change that can alter a stored hash for an input that hashed
before must come with a new version string, because the stored data has to be
mined again.

A change that alters only what `Fingerprint` returns, so that a linked binary
hashes like the objects `Sign` already stored, keeps the version: stored data
stays valid and no re-mining is needed. Such a change updates the goldens in
the same pull request, which names the inputs whose `Fingerprint` hashes change.
For example, `Fingerprint` signs a call or jump through a GOT slot, which
`-fno-plt` builds emit, as the direct call of a PLT build, the same as `Sign`
already did for objects, and this stays `codesig-1`.

The same holds for the strings a client reads from a binary (`elfx.Strings`,
`binfile.Strings`): workers store literals extracted from source, so a change
to which sections of a binary are read keeps `binsig-1`. `elfx.Strings` reads
only `SHT_PROGBITS` sections; the dynamic string table holds symbol names,
not literals, and they matched the source literals of unrelated components.

`literals.VersionStrings` pairs a hash of the preceding literal with a
**plaintext version hint**, not a stored hash or proof of a release. It accepts
two or three numeric fields (up to nine digits each) and preserves patch
letters such as `1.1.1w` and `1.0.2zh`. It skips longer dotted sequences such
as IPv4 addresses and OIDs, and skips unsupported suffixes rather than
reporting `2.4.1-beta` as `2.4.1`. Repeated hints for a prefix hash count
once. If their versions disagree, the client omits the hint for that hash.
For a complete banner such as `SSH-2.0-libssh2_1.11.1`, the hint pairs the
hash of `SSH-2.0-libssh2_` with `1.11.1`, not the SSH protocol version.
Only a standalone banner ending in three numeric fields qualifies.
Stored `binsig-1` hashes do not change.

## Command line

```
binscan codesig sign <file.a|file.o>       # one function hash per line
binscan codesig fingerprint <executable>   # one function hash per line
binscan strings [-tables] <elf|pe|macho>  # one string hash per line
binscan version
```

Hashes are 16 hex digits. `-v` on `codesig` adds the shape hash, instruction
count and names.

## Scope

Supported: x86-64 Linux ELF for code signatures; ELF, Windows PE and macOS Mach-O (thin or fat) for string and table hashes. Out of scope here: indexes,
matching, scoring and any mined data.

## Development

```
go build ./... && go vet ./... && go test ./...
```

`codesig/testdata/tiny.c` documents how the small test inputs were built.

## License

MIT, see [LICENSE](LICENSE).
