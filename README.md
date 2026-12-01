# reCLIdra

A fast, standalone CLI tool for offline static analysis and reverse engineering of 64-bit Windows PE binaries.

Built as a lightweight alternative to heavy GUI tools and script bridges for everyday reverse-engineering workflows: it indexes an entire binary in a single pass (~1 second for a ~50 MB executable), persists a compact binary `.rcidx` cache, and serves subsequent queries in tens of milliseconds. Designed for both human terminal workflows and AI agents / automation scripts (`--json`, pagination, deterministic RVAs).

## Features

- **PE64 Inspection:** headers, sections (`RVA ↔ Raw`, `RWX` permissions), IAT imports, exports, and CodeView RSDS PDB metadata.
- **`.pdata` Function Boundaries:** exact x64 `RUNTIME_FUNCTION` table parsing without heuristics.
- **String Discovery:** extracts null-terminated ASCII and UTF-16LE strings with XREF counts and referencing functions.
- **Full MSVC x64 RTTI Analysis:** dumps `TypeDescriptor`, `CompleteObjectLocator`, `ClassHierarchyDescriptor` (inheritance chain), primary and secondary VTables, and slot classification (`func` / `stub` / `thunk`).
- **Global XREF Indexing:** single-pass Zydis scan across executable sections (`call`, `jmp`, RIP-relative `lea`/`mov`/`cmp`, IAT indirect calls) plus `.rdata` pointer tables (automatically labeling VTable origins such as `ClassName::vtable[N]`).
- **Annotated Disassembler:** disassembles an entire `.pdata` function (or a custom instruction count) with inline comments for strings, imports, RTTI VTables, and target functions.
- **Pattern Scanning & Hex Dumps:** wildcard hex signatures (`??`) mapped to containing `.pdata` functions, plus raw hex + ASCII dumps.
- **Local Binary Cache & REPL:** stores `.rcidx` caches next to `reclidra.exe` under `cache/<target_stem>/<timestamp>_<size>.rcidx` with automatic invalidation when a binary changes; `shell` mode keeps the index resident in RAM.

## Building

From an **x64 Native Tools Command Prompt for VS 2022**:

```bat
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

The executable is emitted directly into the repository root as `reclidra.exe`.

## Usage

Pass the full path to the target PE binary explicitly:

```text
reclidra <command> <full_path_to_exe> [args...] [options...]
```

### Commands

| Command | Description |
| :--- | :--- |
| `info <exe>` | PE headers, sections, PDB info, and index statistics |
| `index <exe> [--rebuild]` | Build or force-rebuild the `.rcidx` cache |
| `str <exe> <query> [-i] [-x]` | Search strings (substring or glob `*`); `-x` includes XREFs |
| `rtti <exe> <pattern> [-i] [-s]` | Search MSVC RTTI classes & VTables; `-s` previews slots |
| `slots <exe> <vtable_rva> [-c N]` | Inspect VTable slots (`.pdata` size, `stub`/`thunk`/`func`) |
| `xrefs <exe> <rva> [-t kind]` | Incoming XREFs (`all\|call\|jmp\|data\|ptr`) |
| `func <exe> <rva>` | Function summary: bounds, incoming XREFs, callees, imports, strings, VTables |
| `disasm <exe> <rva> [-c N]` | Annotated disassembly of full `.pdata` function or `N` instructions |
| `find <exe> <hex_pattern>` | Scan wildcard hex signature (`"48 89 5C ?? 57"`) |
| `bytes <exe> <rva> [len]` | Hex + ASCII dump (default length: 64 bytes) |
| `shell <exe>` | Interactive REPL keeping the index loaded in RAM |

### Common Options

- `--json` — emit machine-readable JSON.
- `--limit, -n <N>` / `--offset <N>` — paginate list results (default `limit=50`, `0` = unlimited).
- `--count, -c <N>` — instruction count (`disasm`) or slot count (`slots` / `rtti -s`).
- `--max-insns <N>` — cap for full-function `disasm` (default `400`).
- `--icase, -i` — case-insensitive matching (`str`, `rtti`).
- `--section <name>` — section filter for `find` (default: executable sections, `*` = all).
- `--no-cache` / `--rebuild` / `--cache-dir <dir>` — control `.rcidx` caching (`RECLIDRA_CACHE_DIR` env var is also supported).

### Examples

```powershell
# Inspect PE headers and build/load the index
.\reclidra.exe info "C:\path\to\app.exe"

# Find RTTI classes matching a glob and preview their first 10 VTable slots
.\reclidra.exe rtti "C:\path\to\app.exe" "*Manager*" -i -s -c 10

# Search strings and show code references
.\reclidra.exe str "C:\path\to\app.exe" "config.json" -i -x

# Summarize and disassemble a function (accepts either RVA or full VA)
.\reclidra.exe func "C:\path\to\app.exe" 0x0012AB00
.\reclidra.exe disasm "C:\path\to\app.exe" 0x0012AB00

# Scan for a byte signature with JSON output
.\reclidra.exe find "C:\path\to\app.exe" "48 89 5C 24 ?? 57 48 83 EC 20" --json

# Launch an interactive REPL session
.\reclidra.exe shell "C:\path\to\app.exe"
```

### YES YOU CAN USE THIS TO PARSE HOI4.EXE!!!
