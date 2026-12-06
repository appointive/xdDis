# xdDis

![xdDis XD logo above “Binary analysis,” beside a control-flow graph](docs/images/xddis-banner.png)

**A disassembler and static analysis workbench written in Rust.**

Open a binary, follow a branch or cross-reference, and inspect the same address in disassembly, intermediate representation (IR), or a control-flow graph. On x86, x86-64, AArch64, and RISC-V, you can also follow the reconstructed C pseudocode back to its instructions. Both the desktop app and the CLI use xdDis's built-in Rust decoders.

[Quick start](#quick-start) · [Desktop](#desktop-workflow) · [Command line](#command-line) · [Architecture support](#architecture-support) · [Plugins](#plugins-and-project-resources)

## Quick start

From the project directory, build the desktop app and CLI with stable Rust and Cargo on Windows, Linux, or macOS.

```sh
cargo build-xddis
```

The build shows the animated cat in an interactive terminal and keeps Cargo's compiler output and exit status. Use `cargo build-xddis --plain` for standard Cargo logs. Redirected output and CI use plain mode automatically.

Run `cargo build-xddis --files` to see which Cargo targets were compiled or cached, followed by the project Rust files referenced by their dependency records. Rust compiles each crate together. For a development build with Cargo's incremental compilation, use `cargo build-xddis --files -- --locked --features gui --bins`.

- **Windows (MSVC)** needs the Visual Studio C++ Build Tools and a Windows SDK.
- **Linux** needs a native C toolchain. On Debian or Ubuntu, install `build-essential pkg-config libgl1-mesa-dev libwayland-dev libxkbcommon-dev` for the desktop build.
- **macOS** needs the Xcode Command Line Tools (`xcode-select --install`).

| Platform | Open the desktop app | Check the CLI |
| --- | --- | --- |
| Windows (Command Prompt) | `target\release\xddis-gui.exe` | `target\release\xddis.exe --help` |
| Linux or macOS | `./target/release/xddis-gui` | `./target/release/xddis --help` |

Pass custom Cargo options after `--` to replace the default build options. For example, `cargo build-xddis -- --release --locked --bin xddis` builds only the CLI. You can also pass a binary path as the first argument when launching the desktop app.

```bat
target\release\xddis-gui.exe program.exe
```

## Desktop workflow

1. Choose **File → Open Binary** or drop a binary into the window. Analysis runs in the background.
2. Select a function in **Explorer** or use **Go to Function** (`Ctrl+P`). Switch between open function tabs to restore the previous view, selection, and scroll position.
3. Inspect the same function in **Disassembly**, **IR**, **Graph**, or **Cross-References**. For x86, x86-64, AArch64, and RISC-V, **C Pseudocode** shows reconstructed code and **Split View** keeps the disassembly and pseudocode in sync.

![xdDis showing a recovered switch statement and its argument types in the C Pseudocode view](docs/images/xddis-desktop.png)

*The desktop app showing C pseudocode recovered from an x86-64 jump table.*

| I want to… | Where to go |
| --- | --- |
| Trace a branch or call | Follow the target in **Disassembly**. In **Graph**, pan with the minimap, scroll to zoom, or double-click a block to open its instructions. |
| See which locations reference an address | Open **Cross-References** for the selected function or instruction. |
| Match pseudocode or IR to machine code | Click an address-linked row. **Split View** keeps disassembly available while the C view loads in the background, then synchronizes the two panes by address. |
| Follow code recovered after a decode gap | Click the resume address in **IR** or **C Pseudocode**. Use **Back to gap** to return. |
| Copy the reconstructed code | Use the copy button in **C Pseudocode**. |
| Search strings, imports, exports, or instruction text | Open **Binary Search** with `Ctrl+Shift+F`, choose a category, and press Enter. The scan runs in the background so you can keep navigating. |
| Load symbols from another directory | Use **File → Load Symbols** and choose the matching debug file. |
| Inspect a different universal Mach-O slice | Use **File → Architecture**. |

Use `Ctrl+O` to open a file, `Ctrl+F` to focus the Explorer filter, `Ctrl+Shift+P` for the command palette, and `Alt+Left` / `Alt+Right` for navigation history. Use `Ctrl+Tab` and `Ctrl+Shift+Tab` to switch function tabs, and `Ctrl+W` to close the active tab.

Choose **File → Save Workspace…** to save a `.xddis` session. Use **File → Open Workspace…** or drop the file into xdDis after restarting. The session restores the tab order, selected instructions, views, and panel sizes. xdDis analyzes the original binary again and checks its content hash. If the file has moved, select its new location when prompted.

The analysis banner shows the current phase and decode budget. During decoding, xdDis saves a local recovery point at the first available boundary after 512 decode attempts, then about every five seconds while work remains. If you close the window during decoding, xdDis stops at the next safe boundary and waits for the save to finish. After a crash, recovery uses the last completed save.

**Saved analyses** lists recovery points newest first, with the binary name, architecture, save date in UTC, decoded instructions, and budget usage. Search by binary name and narrow the results by architecture. Unreadable or invalid backups are marked in the list. If the binary moved, use **Locate Binary…** to select it. xdDis verifies the file against the original fingerprint and saves the new path before you resume.

Automatic recovery files use a compressed base checkpoint and incremental changes committed together with the saved progress. An interrupted write leaves the previous committed point available. xdDis can still open older JSON recovery files and upgrades them when it next saves to the same recovery slot. Manually exported workspaces remain self-contained JSON files.

Use **Delete Backup…** on an entry to review and confirm its removal. Select **Resume Saved Analysis** to keep an entry's budget or **Resume with Higher Limit** to double it. Finishing an analysis clears its own recovery point.

**Pause Analysis** saves at the next decoding checkpoint and lets you continue from the open workspace with **Resume Analysis**. If the status bar reports **Partial analysis**, **Increase Limit** doubles the budget and continues from the pending instructions. **Cancel Analysis** discards the pending load.

Use **Annotations → Rename Function…** or **Edit Comment…** for the selected address. In **C Pseudocode**, use **Rename Variable…** to choose an argument or local. You can also right-click an instruction or a navigable C line to edit its comment. Save the workspace again to keep your edits. Use **Undo Annotation Edit** during the session or restore an original name from the rename dialog.

Right-click a function tab or a graph block to add a named favorite. Open the **Favorites** sidebar from the bookmark icon to jump to a favorite, rename it, or remove it. Block favorites reopen the saved zoom and pan. A saved workspace also restores the latest graph viewport for each function you visited.

Right-click a function tab and choose **Pin Tab** or **Unpin Tab**. Pinned tabs stay on the left and are restored with the workspace. Use **Close Unpinned Tabs** from a tab menu or the **View** menu to keep just the pinned tabs.

Drag a function tab by its name to reorder it within its group. Saving the workspace keeps the order of the pinned and regular tabs.

### Discord Rich Presence

xdDis connects to Discord Desktop at startup using its built-in Discord Application ID and retries if Discord starts later. When you open a binary, its name appears in the compact status and on the first line of the activity card. When you select a function, its address and name take that spot, for example **0x401000 · dispatch_event**. The binary moves to the second line of the card, where it appears as **sample.exe · PE · x86-64**. Hover over the XD logo to see the current view, such as **Inspecting decompiled C**. Rapid navigation is grouped so Discord receives the latest selection. Turn off sharing from **View → Discord Rich Presence…**.

The activity card includes a **GitHub** button and uses the Discord art asset named `xddis` for the XD logo. Discord displays the button to other viewers of the profile.

Maintainers can override the default Application ID using the optional repository Actions variable `XDDIS_DISCORD_APP_ID` or the environment variable of the same name when running Cargo. Upload `assets/xddis-icon.png` under **Rich Presence → Art Assets** with the key `xddis` on any replacement Discord application.

<details>
<summary>Debug symbols and search coverage</summary>

xdDis can read a matching PDB next to a PE image and validates it against the GUID and age in the CodeView record. It also reads embedded DWARF, ELF debug files named by `.gnu_debuglink` beside the binary or in its `.debug` subdirectory, and sibling Mach-O `.dSYM` bundles. Separate DWARF files are matched using the debug link checksum, ELF build ID, or Mach-O UUID as applicable.

For a dSYM bundle, select its object under `Contents/Resources/DWARF/` in the desktop file picker. The CLI also accepts the bundle directory. Matching symbols can supply function names and declarations for arguments and locals. When a variable location cannot be resolved, its declaration may still be available and the affected access keeps its inferred or machine-level form.

Binary Search displays up to 500 matches. String search covers null-terminated sequences of at least five printable ASCII characters, including those encoded as UTF-16LE, in file-backed non-code regions. Instruction results and incoming references reflect the portion of the binary analyzed.

</details>

## Command line

The examples use `xddis` on your PATH. You can substitute the executable path from [Quick start](#quick-start).

| Command | Output |
| --- | --- |
| `xddis info program.exe` | Image layout, entry point, symbols, and imports |
| `xddis disasm program.exe --count 24` | Instruction bytes and assembly from the entry point |
| `xddis analyze program.exe --format json` | Versioned report with functions, blocks, references, and decode issues |
| `xddis decompile program.exe --at main` | C pseudocode for the selected x86, x86-64, AArch64, or RISC-V function |
| `xddis decompile program.exe --emit ir` | Address-linked IR from the entry point |
| `xddis cfg program.exe --format dot` | Control-flow graph in Graphviz DOT format |
| `xddis xrefs program.exe --to main` | References to the specified symbol, address, or import |
| `xddis plugin program.exe --module examples/plugins/indirect-transfers.wat` | Findings from the bundled WebAssembly plugin |

Replace `program.exe` with your binary. Select a location with an exact symbol name, a decimal virtual address, or a `0x`-prefixed hexadecimal address. The `main` examples require that symbol to be present. Commands that accept `--at` default to the image entry when available.

```sh
xddis analyze program.exe --format json > analysis.json
xddis decompile program.exe --at main --debug-symbols program.pdb
xddis decompile program.exe --emit ir-json > function.ir.json
xddis cfg program.exe --format dot > function.dot
xddis disasm universal-app --arch aarch64 --count 16
xddis disasm program.exe --syntax att --count 16
xddis cfg code.bin --raw riscv64 --base 0x80000000
```

Run `xddis <command> --help` for the options available to each command. Use `--entry` to add analysis starting points and `--max-instructions` to adjust the default 250,000-instruction budget.

## Architecture support

| Architecture | Binary formats | IR | C pseudocode |
| --- | --- | --- | --- |
| x86 and x86-64 | PE, ELF, Mach-O, raw | Lifted operations and control flow | Yes |
| AArch64 | PE, ELF, Mach-O, raw | Typed scalar arithmetic, selected NEON operations, memory access, and control flow | Scalar and selected NEON operations with structured control flow |
| RISC-V 32 and 64 | ELF, raw | Typed integer operations and control flow | Integer operations and structured control flow |
| LoongArch64 | ELF, raw | Control flow with assembly | — |
| eBPF (little-endian) | Raw, linked and relocatable ELF | Control flow with assembly | — |

The loader accepts little-endian images. Raw input is available through the CLI with `--raw x86`, `x64`, `aarch64`, `riscv32`, `riscv64`, `loongarch64`, or `ebpf`. For linked images, `--arch` selects a universal Mach-O slice or verifies the architecture of a thin image. Automatic slice selection prefers x86-64, then x86, then AArch64.

For ELF images without section headers, xdDis maps code from `PT_LOAD`, recovers dynamic symbols and imported versions from `PT_DYNAMIC`, and validates function starts against unwind records indexed by `PT_GNU_EH_FRAME`. On x86-64, AArch64, and RISC-V, this also restores PLT and GOT names and cross-references. Use `xddis xrefs file.elf --to 'strlen@GLIBC_2.17'` to inspect references to every slot for a versioned import.

- **x86 and x86-64** share typed operands and register effects between decoding, analysis, and lifting. Disassembly also covers `movbe` and `crc32`. The decompiler recovers common branches, loops, guarded x86-64 jump tables, and selected BMI1/BMI2 operations. It follows register comparisons through control-flow joins and keeps track of which flags survive on every incoming path. On x64, fixed integer and pointer calling signatures come from PDB, DWARF, and selected Windows CRT or glibc imports such as `strlen`, `memcmp`, and `free`. ELF import search and cross-references link PLT thunks and GOT slots to versioned dynamic symbols. SIMD support includes selected SSE, AVX, and AVX-512 operations such as mixed-precision conversions, rounding, and per-lane masking.
- **AArch64** includes scalar bit reversal, byte reversal, bit counts, bitfield operations and aliases, division, multiply-add and multiply-subtract, shifts, and rotations. Vector coverage includes selected SVE, SVE2, SME, and SME2 instructions. The graph and IR recover guarded relative jump tables in ELF, PE, and Mach-O images when the table bytes are verified as read-only. ELF analysis names PLT calls and tail jumps, including BTI and PAC entries, and resolves GOT pointer transfers within a basic block. The IR shows the versioned symbol and slot.
- **RISC-V** supports 16-bit compressed and 32-bit encodings, including common integer, atomic, floating-point, and system-register instructions. Extension coverage includes Zicond, Zawrs, Zihintpause, and selected Zba, Zbb, Zbc, Zbs, Zbkb, and Zbkx operations. The graph and IR recover bounds-checked relative jump tables on RV32 and RV64, including dispatches that mix 16-bit and 32-bit instructions. The IR presents branch comparisons with their operand width and signedness.
- **LoongArch64** decodes scalar instructions and common 128-bit LSX and 256-bit LASX operations, including integer and floating-point arithmetic, comparisons, shifts, lane transfers, and vector loads and stores. It resolves direct PC-relative control flow and tracks PC-relative data addresses for scalar and vector memory operands, including the multi-register sequences used by the extreme code model.
- **eBPF** decodes ALU32 and ALU64 operations, memory operands, two-slot immediates, branches, and helper and local calls. Relocatable ELF objects use synthetic section addresses for navigation. `R_BPF_64_32` resolves calls between sections, and `R_BPF_64_64` resolves addresses and feeds cross-references for later loads and stores. Undefined symbols remain named in the listing and imports. Function and data names come from the ELF symbol table.

For RV32 and RV64, the IR lifts integer arithmetic, shifts, register moves, address calculations, and integer memory accesses, including compressed instructions. It shows extensions such as `sext.32->64` and emits the same operations as structured `riscv_effect` objects with `--emit ir-json`. Register indices are architectural numbers. Binary results and loads follow the RISC-V rules for the given width. Instructions outside this coverage appear as assembly in the IR.

RISC-V IR shows stack accesses relative to the stack pointer on entry, so different base registers can identify the same location, such as `stack[-0x18]`. It retains offsets across branches when the incoming paths agree and can follow saved stack pointers through full-width stores and reloads. JSON exports the signed byte offset, access width, and original register number when the access transfers that register's entry value.

RV32 and RV64 C pseudocode translates the integer IR into assignments, conditions, and structured branches, loops, and switches. It uses observed ABI locations for inferred inputs and matching DWARF names and types for supported scalar signatures. Calls and tail calls can use those signatures or known versioned glibc imports to display arguments and return values. The RV32 view reconstructs fixed 64-bit integer arguments from register pairs, split register and stack values, or aligned stack pairs. It combines both return registers for known 64-bit results. The C view uses incoming parameter names and constants when it can prove their values, and can represent private outgoing stack stores as local assignments. Machine effects, calls with unresolved signatures, and decode gaps have explicit markers.

For ELF binaries marked ILP32E, xdDis uses `a0` through `a5` and four-byte stack alignment, including for 64-bit arguments split across a register and the stack. The ABI is detected from the ELF header and applies to IR inference even when DWARF is unavailable.

For the standard RISC-V integer calling convention, the IR lists observed incoming argument registers and reads from proven unmodified incoming stack locations. It shows each outgoing argument's register or stack offset and reports proved constants and forwarded stack inputs at the call instruction. At a normal return, an `a0` value written locally or supplied by a recognized call can be shown as an integer result candidate, with its constant value when proved. This evidence is available in the desktop IR and JSON export.

<details>
<summary>Analysis and decompilation limits</summary>

Function discovery uses entry points, symbols, executable exports, and supported metadata such as PE exception tables, ELF `.eh_frame`, and Mach-O `LC_FUNCTION_STARTS`. Analysis follows direct control flow. On AArch64 and RISC-V, selected PC-relative instruction sequences can also provide code or data references. On x86-64, bounds-checked tables of relative offsets or absolute pointers can be recovered as ordered switch destinations. IR and JSON preserve slot order, including repeated destinations. The C view can group cases and recover a default branch and selector offsets.

On AArch64, x86-64, RV32, and RV64 ELF executables, xdDis can discover `main` by tracing the callback passed to a versioned glibc `__libc_start_main` import. It verifies executable targets from direct address calculations and GOT pointers backed by RELA or RELR records, including in files without section headers. The recovered function is available in the function list and through `--at main`. Cross-references record its runtime callback.

AArch64 ELF analysis can also follow indirect calls through relocated code pointers in read-only or GNU RELRO data. It preserves the order of indexed slots and distinguishes a proven local index bound from candidates obtained by scanning consecutive relocations. The graph and IR summarize the dispatch, the IR JSON includes each slot, and cross-references link to discovered functions.

AArch64 switch recovery recognizes guarded relative tables with 8-, 16-, and 32-bit entries in ELF and raw images. The IR retains case numbers from selector adjustments, repeated destinations, and the default branch. The graph and cross-references follow the decoded case destinations.

AArch64 IR describes scalar arithmetic, logical operations, bitfields, register selects, and ordinary integer loads and stores. It distinguishes `sp` from the zero register, shows sign and zero extension, and records the order of paired transfers and base writeback. Conditional branches show the register test or NZCV condition. Text and JSON retain instruction addresses, and operations outside this coverage keep their assembly text.

With matching DWARF or PDB scalar pointer types, the AArch64 C view renders loads and stores as element accesses such as `src[slot]` and `out[1] = value`. It follows pointer copies and constant offsets through the control-flow graph, including ordinary paired transfers. If the access width, element type, or pointer origin cannot be matched, it keeps the explicit memory operation.

When debug symbols describe the layout of a structure, the C view recovers member names for exact scalar accesses. Examples include `record->reading.count`, `record[1].reading.status`, and `records[i].reading.count`. It follows signed and unsigned indices through shifts and multiply-add instructions when the byte stride matches the record size. With matching DWARF or PDB layouts, it can render a bit-field read as `record->flags` and recover assignments such as `records[i].delta = value`. When one store combines independent updates, the C view can show each field assignment separately, including in packed records. Partial updates, volatile accesses, union storage, and sequences that reuse the raw storage value retain explicit memory operations.

AArch64 IR also reports observed integer inputs in `x0`–`x7` and on the incoming stack, together with the width of each observed access. It resolves fixed stack and frame-pointer references relative to entry `sp`, including paired transfers, and marks candidates for an integer result in `w0` or `x0` at ordinary returns. These observations can be partial. For example, a call can invalidate an incoming register before its next read, and a load from a slot overwritten on one incoming path supplies no evidence for a stack argument.

AArch64 C pseudocode uses those observations to show integer arguments, return expressions, and independent stack slots in leaf functions. Matching debug information provides parameter names and types for supported register-only scalar signatures. The C view renders regular branches, loops, and recovered switches with their original case values and default target. Intrinsics and assembly mark machine effects that still need lifting, and decode gaps remain navigable in Split View.

The AArch64 decoder and IR also cover scalar `_Float16`, `float`, and `double` arithmetic, fused multiply-add, comparisons, selects, conversions, and loads and stores. The C view can recover floating-point arguments and returns, and matching DWARF or PDB data supplies declared types and argument names. Comparisons preserve the distinction between ordered and unordered inputs, including the fallback flags of conditional compares. Fixed-point conversions and operations with architecture-specific rounding remain explicit intrinsics.

AArch64 calls with fixed scalar signatures can use matching DWARF or PDB data and recognized versioned glibc imports. The IR records integer and floating-point argument registers, outgoing stack offsets, known constants, and the result register. The C view can forward arguments through register moves, show typed scalar stack slots, and render ordinary or tail calls, including the packed stack layout used on macOS. An unproven signature or tail transfer keeps its machine-level representation.

The AArch64 NEON IR records element widths, lane counts, accumulator reads, transfers, and memory writeback. Widening and narrowing operations carry separate input and output types, and upper-half packing records the preserved low half. The C view renders mixed-width arithmetic, floating-point conversions, lane permutations, and interleaved loads and stores using typed intrinsics over the shared SIMD register file. Matching DWARF can name and type fixed calls with 128-bit vector arguments and returns when the vector arguments fit in registers.

The AArch64 C view also recovers element indices from fixed counter steps and memory strides. In counted loops that share a single final test, it can carry the index through several blocks and merge pointer offsets that agree on all incoming paths. It follows local pointer copies, retains branch-dependent updates, and uses matching debug types to express array accesses and calculated tail offsets. The renderer preserves the first iteration of post-tested loops and retains pointer values still used after the loop.

When a shorter vector loop or a scalar tail starts at a computed element offset, the C view can continue indexing from that element. It checks which register value formed the address and whether the stride uses the same units as the counter. When every supported entry path guarantees a nonempty interval, the test moves into the `for` header.

The C view can also turn a fixed-stride cursor compared with an end pointer into an indexed `for` loop, even when the loop starts at the function entry. Matching debug types give accesses such as `src[i]` and `dst[i]`. It uses the cursor's offset at the comparison to distinguish inclusive and exclusive bounds and reconstructs the final cursor when later code reads it. A single-element stride can use an element bound when the compared addresses have matching low bits. Other recovered forms keep the unsigned byte-distance test.

For 64-bit countdowns initialized by shifting a count into bytes, the C view uses an iteration index when the decrement divides every possible initial value. Streams with different element widths can share that index. The bound preserves unsigned wraparound, including the full cycle when the shifted counter starts at zero and the machine still enters the loop.

AArch64 disassembly and IR cover register and immediate `CCMP` and `CCMN` at both integer widths. The C view can fold adjacent comparisons followed by a branch into a compound condition. It preserves NZCV assignments when subsequent instructions read those flags.

The disassembly uses the standard `CSET`, `CSETM`, `CINC`, `CINV`, and `CNEG` aliases where applicable. The C view reuses proven integer comparisons for branches and conditional selections across flag-preserving instructions and matching control-flow joins. If an operand has changed or the incoming conditions differ, it keeps the saved NZCV value.

The AArch64 C view expands signed and unsigned bitfield moves, insertions, and register-pair extracts into shifts and masks. It preserves untouched destination bits and recognizes the `CSET` followed by a one-bit signed extract that some compilers use to produce a full-width Boolean mask.

AArch64 disassembly and IR cover 32-bit and 64-bit `ADC`, `ADCS`, `SBC`, and `SBCS`, including the `NGC` and `NGCS` aliases. The C view renders additions and subtractions across multiple registers as arithmetic. It folds a carry or borrow into an unsigned comparison when the required values are still available and preserves NZCV when later instructions need it.

AArch64 ordering comparisons across multiple registers can also appear directly in C. For example, a 128-bit unsigned comparison can become `a_hi < b_hi || (a_hi == b_hi && a_lo < b_lo)`. Signed comparisons apply the sign to the high word and compare lower words as unsigned. This recovery works for Boolean results and branches.

For fixed AArch64 call frames, the C view can omit verified register saves, frame setup, and stack adjustments. It can place outgoing constants in the call expression and represent independently written outgoing arguments as C variables. The renderer keeps explicit memory when an alias may escape or when code reads a stack area that a callee may overwrite. The disassembly and IR retain the underlying instructions.

For 32-bit AArch64 selectors, xdDis can trace bounds through helper returns, branch tests, and AAPCS64 callee-saved registers. It explores the supported helper paths over known values and read-only ELF data. Bounds that depend on a particular invocation carry the direct caller's address in the graph and IR.

Instruction coverage varies by extension. Analysis reports overlapping instruction boundaries and decode issues. When there is enough evidence to resume after an unknown encoding, the recovered code is shown separately with a resume marker. Register and flag inference stops at the gap. Indirect targets may remain unresolved.

On x86-64, the C view uses DWARF and PDB to name exact integer accesses to structure members. It follows register copies and scaled indices through constant offsets, including non-power-of-two record sizes. An indexed load can appear as `records[i].reading.count`. When an index is calculated at 32 bits, the C view preserves wraparound and the subsequent sign or zero extension, for example `records[(int32_t)(i + k)].reading.count` for unsigned inputs. Partial fields, volatile members, and addresses that disagree across incoming paths keep their explicit memory form.

Without matching debug information, the C view infers common integer and pointer types from Windows x64, System V x64, and x86 stack calling conventions. Unsupported operations may appear as `__asm(...)`, and control flow that cannot be structured may retain labels and jumps.

</details>

## Plugins and project resources

The desktop **Plugins** catalog (`Ctrl+Shift+X`) installs local `.wasm` and `.wat` modules. A plugin reads a snapshot of the selected function and can return findings linked to instruction addresses. The CLI can run the same modules directly.

- [Plugin API and authoring guide](docs/plugins.md)
- [Bundled Indirect Transfers example](examples/plugins/indirect-transfers.wat)
- [Roadmap and project ideas](IDEAS.md)
- [Security policy and private reporting](SECURITY.md)
- [Transparent XD logo](assets/xddis-icon.png) and [Windows icon](assets/xddis.ico)

Run the test suite with `cargo test --locked --features gui`.
