# reCLIdra 

Offline CLI indexer and annotated disassembler for 64-bit Windows PE binaries (in particular for hoi4.exe).

reCLIdra indexes a 50+ MB MSVC x64 executable in a single pass, writes a binary `.rcidx` cache to disk, and serves follow-up queries directly from that cache. Every command supports `--json`, pagination, and deterministic RVAs for scripts and AI agents, alongside plain terminal output and an interactive `shell` mode.

## Features

- Parses PE64 headers, sections (`RVA <-> Raw`, `RWX` flags), IAT imports, exports, and CodeView RSDS PDB metadata.
- Reads x64 `.pdata` `RUNTIME_FUNCTION` tables with `.xdata` `UNW_FLAG_CHAININFO` chunk stitching, stack-frame and saved-register unwind metadata, and basic-block bounds for leaf functions.
- Extracts null-terminated ASCII and UTF-16LE strings with XREF counts, referencing functions, and MSVC `/GF` pooled suffix matching.
- Recovers MSVC x64 RTTI (`TypeDescriptor`, `CompleteObjectLocator`, `ClassHierarchyDescriptor` with `PMD` inheritance offsets and `dbghelp` template demangling), primary and secondary VTables, and slot types (`func`, `stub`, `thunk`, `getter`, `setter`, `adjustor`, `deleting dtor`).
- Builds a global XREF index via a `.pdata`-guided Zydis scan (`call`, `jmp`, `read`, `write`, `lea`, IAT indirect calls) plus `.reloc` `DIR64` pointer tables across `.rdata` and `.data`, labeling VTable origins like `ClassName::vtable[N]`.
- Disassembles full `.pdata` functions (including chained chunks) or fixed ranges with `loc_` branch labels, MSVC switch jump-table detection, 1-hop IAT thunk resolution, exports, strings, and VTable annotations.
- Recovers x64 register call arguments (`xrefs -a`), bundles function metadata, XREFs, and disassembly into one payload (`context`), reconstructs C++ class field layouts from constructors and VTable methods (`layout`), and diffs RTTI VTables and strings across builds (`diff`).
- Scans wildcard hex patterns (`??`) mapped to containing functions, dumps raw hex + ASCII, and persists `.rcidx` caches under `cache/<target_stem>/<timestamp>_<size>.rcidx` with automatic invalidation when the binary changes.

## Building

From an **x64 Native Tools Command Prompt for VS 2022**:

```bat
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

The executable is emitted into the repository root as `reclidra.exe`.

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
| `rtti <exe> <pattern> [-i] [-s]` | Search MSVC RTTI classes & VTables (`--base`, `--exclude`); `-s` previews slots |
| `slots <exe> <vtable_rva> [-c N]` | Inspect VTable slots (`.pdata` size, `stub`/`thunk`/`func`/getter/adjustor) |
| `xrefs <exe> <rva> [-t kind] [-a]` | Incoming XREFs (`all\|call\|jmp\|read\|write\|lea\|data\|ptr`); `-a` recovers call args |
| `func <exe> <rva>` | Function summary: bounds, unwind, callers, callees, indirect `.data` calls, imports, strings, VTables |
| `sig <exe> <rva>` | Recover Microsoft x64 ABI inputs/return & SafetyHook 14B prologue / thunk safety |
| `callgraph <exe> <rva>` | Recursive call tree with sizes, XREF counts, VTables, and strings (`--depth`, `--min-size`) |
| `disasm <exe> <rva> [-c N]` | Annotated disassembly with `loc_` labels and switch jump tables |
| `context <exe> <rva>` | Unified function bundle (metadata, VTable slots, XREFs + args, disasm) |
| `layout <exe> <class_or_vtable>` | Reconstruct C++ class fields from constructors & VTable methods |
| `diff <old_exe> <new_exe>` | Compare RTTI VTables (added/removed/slot changes) & strings between builds |
| `find <exe> <hex_pattern>` | Scan wildcard hex signature (`"48 89 5C ?? 57"`) |
| `bytes <exe> <rva> [len]` | Hex + ASCII dump (default length: 64 bytes) |
| `sym <exe> <list\|set\|del\|clear>` | Manage persistent user symbol overlay (`symbols.json`) |
| `shell <exe>` | Interactive REPL keeping the index loaded in RAM |
| `mcp <exe>` | Run stdio JSON-RPC 2.0 MCP server keeping index & symbols in RAM |

### Common Options

| Option | Description |
| :--- | :--- |
| `--json` | Emit machine-readable JSON |
| `--limit, -n <N>` / `--offset <N>` | Paginate list results (default `limit=50`, `0` = unlimited) |
| `--count, -c <N>` | Instruction count (`disasm`), slot count (`slots` / `rtti -s`), or method cap (`layout`) |
| `--max-insns <N>` | Cap for full-function `disasm` / `context` (default `400`) |
| `--max-xrefs <N>` | Cap for incoming XREFs in `context` (default `25`) |
| `--icase, -i` | Case-insensitive matching (`str`, `rtti`, `layout`) |
| `--args, -a` | Recover `rcx`/`rdx`/`r8`/`r9` call arguments (`xrefs`) |
| `--base <ClassName>` | Filter RTTI classes inheriting from a base class (`rtti`) |
| `--exclude <glob,...>` | Exclude RTTI classes matching comma-separated globs (`rtti`) |
| `--depth, -d <N>` | Max recursion depth for `callgraph` (default `2`) |
| `--min-size <B>` | Minimum callee size in bytes for `callgraph` (default `0`) |
| `--section <name>` | Section filter for `find` (default: executable sections, `*` = all) |
| `--no-cache` / `--rebuild` / `--cache-dir <dir>` | Control `.rcidx` caching (`RECLIDRA_CACHE_DIR` env var is also supported) |
| `--symbols <path>` | Override path to user `symbols.json` overlay |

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

# Inspect incoming calls with recovered register arguments
.\reclidra.exe xrefs "C:\path\to\app.exe" 0x0012AB00 -t call -a

# Dump a single JSON bundle (metadata, VTable slots, XREFs + args, disasm)
.\reclidra.exe context "C:\path\to\app.exe" 0x0012AB00 --json

# Reconstruct C++ class fields from constructors and VTable methods
.\reclidra.exe layout "C:\path\to\app.exe" "CButtonStandard"

# Diff RTTI VTables and strings between two builds
.\reclidra.exe diff "C:\path\to\old.exe" "C:\path\to\new.exe"

# Scan for a byte signature with JSON output
.\reclidra.exe find "C:\path\to\app.exe" "48 89 5C 24 ?? 57 48 83 EC 20" --json

# Launch an interactive REPL session
.\reclidra.exe shell "C:\path\to\app.exe"
```