# Review guide

Instructions for automated code review (`.github/workflows/pr-review.yml` hands Claude this file as the base branch has it) and for any agent asked to review a diff. Human reviewers can use it too.

binscan is the library both the mining worker and the client use to hash binaries and sources, so its hashes must come out the same on both sides, on every platform the clients ship, and a malformed binary must not crash or stall it. CI (gofmt, vet, build, vet on 32-bit targets, `go test ./...`) already covers formatting and the golden tests; do not repeat it. The rules below come from [README.md](README.md).

## Always flag

- **Hash stability.** Any change to normalization, instruction decoding, ordering, the hash function, string or table extraction, or the filters in `codesig` and `literals` that can alter a stored hash (the output of `codesig.Sign` or of the `literals` extractors) for an input that hashed before, without a new version string (`codesig.Version` = `codesig-1`, `literals.Version` = `binsig-1`). Also an edit to a `Sign` or `literals` golden that is not paired with a version bump: the goldens exist to fail on exactly this. Name an input whose hash changes. A change to `Fingerprint` output alone keeps the version when it makes linked code hash like the objects `Sign` stores (see the README); flag it only when it changes `Sign`, lacks a golden, or makes a linked binary stop matching objects it matched before.
- **Hash format.** A hash that is not 8 bytes printed as 16 lowercase hex digits, or a CLI output (`binscan codesig`, `binscan strings`) that changes shape: one hash per line, `-v` adding the extra columns.
- **Untrusted input bounds.** Parsing of ELF, `.eh_frame`, Go build info, JVM class files and jars, .NET assemblies, PyInstaller and asar archives, and container layers that trusts a length, offset, count or name from the file: slice or index without a bounds check, allocation sized by a header field, unbounded recursion or loop, an archive entry path that escapes its directory, a decompression with no size cap. Say what a crafted file then does (panic, huge allocation, hang).
- **32-bit and portability.** Integer arithmetic on file offsets or lengths in `int`, `uintptr` or `unsigned` types that overflows or fails to compile on `linux/arm`, `linux/386` or `windows/386` (CI vets these; it cannot catch a wrong result), and endianness or path-separator assumptions.
- **Nothing leaves the machine.** Network calls, telemetry, or writes outside what the caller asked for. This module only reads and hashes.
- **Scope.** Indexes, matching, scoring or mined data added here: they belong server side. Public API (`codesig.Sign`, `codesig.Fingerprint`, `literals.Extract`/`Hash`/`TableKeys`, the `features` claim types) changed incompatibly without saying so, since the worker and client import it.
- **Determinism.** Output order or a hash that depends on map iteration, goroutine completion order, the clock or the locale.

## Do not flag

- Style, wording, naming or comment density, unless the name is wrong about what the code does.
- Recorded binaries and expected hashes under `testdata/` when the version string was bumped for them.
- Lack of support for non-x86-64 architectures in `codesig`: the README scopes it to x86-64 Linux ELF.

## Severity

Mark a finding as important only when you can name the input that breaks and what the consumer then sees: a hash that differs between worker and client, a crash on a crafted file, a build that fails on a 32-bit target. Without that, it is a question: ask it as one.
