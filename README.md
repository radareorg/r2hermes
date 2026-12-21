# r2hermes

![CI](https://github.com/radareorg/r2hermes/actions/workflows/ci.yml/badge.svg)
![Meson](https://github.com/radareorg/r2hermes/actions/workflows/meson.yml/badge.svg)
![Windows](https://github.com/radareorg/r2hermes/actions/workflows/windows.yml/badge.svg)

Meta's React Native Hermes bytecode assembler, disassembler, decompiler, and compation radare2 plugins.

<p align="center">
<img width="250px" height="500px" src="r2hermes500.png" />
</p>

## Features

- Disassemble Hermes bytecode (v51 .. v99)
- Decompile to JavaScript pseudocode
- Assemble instructions
- Parse binary headers
- Verify and fix footer hash (for binary patching)
- Full radare2 integration

## Installing

### From r2pm (recommended)

```bash
r2pm -ci r2hermes
```

### From source

Build the `r2hermes` cli tool and install the `radare2` plugin:

```bash
make && make user-install
```

The same oneliner can be done with meson (to please Windows and anti-make users)

```bash
meson setup build
ninja -C build
ninja -C build install
```

### Debugging

You can do a build with symbols and address sanitizer to help you debugging crashes

```bash
make debug
# or
make asan
```

## Usage

Open a Hermes bytecode file:

```bash
r2 index.android.bundle
```

### Commands

```
[0x00000000]> pd:h?
Usage: pd:h[subcommand]
  pd:h           - Decompile function at current offset (or all if not in function)
  pd:hc [id]     - Decompile function by id
  pd:ha          - Decompile all functions
  pd:hf          - List all functions
  pd:hj [id]     - JSON output for function
  pd:ho [id]     - Decompile with offsets (addresses) per statement
  pd:hoa         - Decompile all with offsets
  pd:h?          - Show this help
  .(fix-hbc)     - Fix/update footer hash (for binary patching)
```

```
[0x00000000]> r2hermes-?
Usage: r2hermes[-arg]  # see also pd:h for decompilation
  r2hermes-h       - help message (same as r2hermes-?, see pd:h? too)
  r2hermes-A       - Import symbols and entrypoints
  r2hermes-AA      - Also import strings and SLP literal comments/xrefs
  r2hermes-AAA     - Also analyze bytecode references
  r2hermes-AAAA    - Also perform full analysis (aaa)
  r2hermes-E[jq]   - List direct eval instruction sites (j=JSON, q=addresses only)
  r2hermes-H       - Show file information and hash status
  r2hermes-L[?]    - SLP literal cache: list/scan/reset/format/toggle
  r2hermes-S[jr?]  - emit SBOM from SLP literals (j=CycloneDX JSON, r=raw input)
```

The analysis levels are cumulative, like `r2flutter-A` and `r2unity-A`.
Use `r2hermes-A` to import symbols and entrypoint flags, and `r2hermes-AA` to
also import string flags and metadata, plus SLP literal flags, comments, and
constructor references. `r2hermes-AAA` adds reference analysis over each
function's bytecode range; `r2hermes-AAAA` additionally runs `aaa` to analyze
functions and control flow. Addresses follow `io.va`, and the commands preserve
the current seek and flagspace. Use `r2hermes-A?` for analysis help.

With radare2 ABI 212 or newer, every analysis level labels existing functions
that have an exact source record at their start. Run `r2hermes-A` again after
creating functions manually. Inspect a label with `afio` or list it with `aflo`.

- `app` marks JS, JSX, TS or TSX sources matching the global function's file,
  excluding `.bundle.js` and `.min.js`.
- `lib` marks dependencies under `node_modules`.
- `rt` marks Metro's `metro-runtime` package and `hermes:` sources.
- `sys` marks `node:` sources.
- `unk` covers missing or inconclusive evidence, including stripped bundles.

Dependency and runtime paths take precedence over the entry filename.
Existing labels are preserved.

`r2hermes-L` lists the constructor instruction addresses after `xrefs=`.
Object literal addresses point to their serialized values; their keys or shapes
can be shared by objects with different values. Pools can also share values, so
`r2hermes-Lx <addr>` lists every matching entry. Use the constructor addresses
on each row to navigate to that specific object. Text output follows `io.va`.

### Examples

```bash
# Decompile function at current address
[0x00001234]> pd:h

# Decompile function by ID
[0x00000000]> pd:hc 42

# Decompile all functions
[0x00000000]> pd:ha

# List all functions
[0x00000000]> pd:hf

# Show file info and hash status
[0x00000000]> r2hermes-H

# Fix footer hash (for binary patching)
[0x00000000]> .(fix-hbc)
```

### Footer Hash Patching

Hermes validates a SHA1 footer hash at runtime. When patching binaries:

```bash
# Check hash status
r2 file.hbc -qc 'r2hermes-H'

# Fix/add footer hash (works with or without existing footer)
r2 -wqc '.(fix-hbc)' file.hbc
```

## Configuration (radare2)

```bash
# Format buffer literals on multiple lines
e r2hermes.pretty_literals=true

# Append buffer literals as comments in disassembly (off by default)
e r2hermes.inline_buffer_literals=false

# Suppress comments in output
e r2hermes.suppress_comments=false

# Show bytecode offsets per statement
e r2hermes.show_offsets=false

# Skip decompiler passes (for debugging)
e r2hermes.skip_pass1=false  # Metadata collection
e r2hermes.skip_pass2=false  # Code transformation
e r2hermes.skip_pass3=false  # For-in loop parsing
e r2hermes.skip_pass4=false  # Closure variable naming
```

When a large buffered array is used repeatedly, whole-bundle decompilation emits
one definition per pool offset and element count. Each use calls a generated
function that creates a fresh array. Single-function decompilation keeps the
literal at its use site.

## Dependencies

- C11 compiler (gcc, clang)
- radare2 (for plugins, optional)

## License

This project is licensed under the BSD license.

### Metro module boundaries

On radare2 ABI 213 or newer, run `r2hermes-A` after creating functions
and inspect `afim` or the `module` field in `afij`. The plugin recognizes
the contiguous global `__d(factory, numericId, dependencies)` registration
sequence and follows unique lexical closure parents. It does not propagate
ownership through calls. A Metro ID such as `metro:0` is local to one bundle
and says nothing about app or library origin. Other registration layouts
may be missed. If no Metro ID is available, the plugin uses an exact source
filename when available. Existing ownership takes precedence.
