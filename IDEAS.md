# xdDis product ideas

xdDis provides static analysis for x86, AArch64, RISC-V, LoongArch64, and eBPF. The desktop app has disassembly, IR, C pseudocode for x86, AArch64, and RISC-V, control-flow graphs, cross-references, binary search, and a WebAssembly plugin catalog. The decompiler can use matching PDB and DWARF symbols.

## Next release

- [x] **Save and reopen an analysis workspace.** Restore the selected function, open tabs, and panel layout. Identify the binary by content hash and let the user locate it again if it moved.
- [x] **Rename and annotate.** Rename functions, arguments, and locals and attach address-based comments from disassembly or pseudocode. Save edits in the workspace, undo them during the session, and inspect original names.
- [x] **Search binary contents.** Search strings, imports, exports, and instruction text in a dedicated sidebar. Open matching code locations or follow incoming references from addressed results.
- [x] **Keep the desktop responsive during binary search.** Run each scan in the background, show progress in the sidebar, and publish results only for the current request.
- [x] **Prepare C pseudocode in the background.** Keep Split View usable during decompilation and display results for the selected function.
- [x] **Move IR and graph layout off the UI thread.** Cache four recent functions per view and workspace for IR, C, and the graph. Preserve the graph zoom and pan while its layout is cached.
- [ ] **Cancel stale view preparation.** Stop building an uncached view when the user has moved on, so the latest request starts sooner on large functions.
- [ ] **Measure desktop responsiveness on large functions.** Add repeatable fixtures and measure initial rendering, function navigation, and the time to revisit a cached graph.
- [x] **Synchronize split editors.** Show the disassembly and pseudocode side by side with a shared instruction selection.
- [x] **Navigate and highlight recovered code.** In the IR and C editors, follow a decode gap to the resumed block and use Back to gap to return to its origin. Use a distinct gutter and background for recovered code.
- [x] **Keep several functions open.** Give each function a tab with its own address, active view, editor layout, and scroll position. Switch and close tabs from the keyboard or tab bar.
- [x] **Pin function tabs.** Keep pinned tabs on the left with their own scrolling area, close unpinned tabs in one action, and restore pins with the workspace.
- [x] **Reorder function tabs by dragging.** Reorder pinned and regular tabs within their groups and restore both orders with the workspace.
- [x] **Share xdDis activity on Discord.** Report the current analysis task, file name, binary format, architecture, and selected function name and address through optional Rich Presence.
- [x] **Add a graph minimap.** Show the viewport and let users click or drag to move across control-flow graphs.
- [x] **Save named function and graph favorites.** Favorite a function or a graph block. A block favorite captures its zoom and pan. The workspace also restores the latest graph viewport for each visited function.
- [x] **Make partial analysis actionable.** Show phase and decode-budget progress, cancel pending analysis, and rerun with a higher limit while preserving the open workspace.
- [x] **Resume partial analysis incrementally.** Save decoded instructions, pending work, and recovery state in the workspace so raising the limit resumes at the saved budget.
- [x] **Pause and resume an analysis.** Automatically save the paused workspace at its decoder checkpoint and offer to resume it at startup.
- [x] **Recover from an interruption.** Save decoder progress periodically while analysis runs and offer to resume the last saved point at startup after a closure or crash.
- [x] **Save before closing xdDis.** Stop active decoding at its next safe boundary and finish writing the recovery file before closing the window.
- [x] **Preview and extend saved analysis at startup.** Show the binary name, decoded instruction count, and saved budget usage. Let the user resume with the original budget or double it from the recovery card.
- [x] **Keep several recoverable analyses.** Give each analysis its own recovery file. List saved analyses newest first with binary name, architecture, progress, and save time, and resume the selected entry.
- [x] **Manage the recovery list.** Search binary names, combine the search with an architecture filter, and delete an individual recovery point after confirming its binary and save time.
- [x] **Save compact incremental checkpoints.** Store compressed decoder changes in a transaction, compact long chains, and keep loading the original JSON backups. Test recovery from an interrupted write and measure checkpoint size on a repeatable fixture.
- [x] **Measure checkpoints on large real workspaces.** Compared file size, save time, and resume time on two PE builds with and without matching PDBs. [Recovery benchmark](#recovery-benchmark)
- [x] **Reduce save and resume latency on large checkpoints.** Batch gzip writes, reuse a bounded JSON read buffer, and replay front-of-queue changes in place. Reran the PE/PDB benchmark and verified crash recovery and archive compatibility. [Recovery benchmark](#recovery-benchmark)
- [x] **Reuse the saved revision after reopening.** Pass the restored checkpoint to the recovery writer and reuse it for the first autosave after restarting. Keep checking the archive path and revision before writing. Use the Rust `zlib-rs` backend with the existing gzip format. [Recovery benchmark](#recovery-benchmark)
- [x] **Validate recovery files without restoring the binary.** Mark invalid backups and missing binaries in the list. Verify a relocated binary against the saved fingerprint and update its path before resuming.
- [ ] **Measure recovery list latency with many large archives.** Track startup list time and peak RAM when several checkpoints need validation, including backups that require SQLite rollback.

## Recovery benchmark

The inputs were two x86-64 PE builds of `xddis-gui.exe` on Windows 11 with a Ryzen 7 5700X. The Release executable was 12.65 MiB and its PDB was 5.91 MiB. The Debug executable was 26.71 MiB and its PDB was 184.25 MiB. Both implementations used the same staged files. Each executable was tested with its matching PDB and with the PDB unavailable. The PDBs supplied 662 and 92,368 symbol-backed function entries respectively at the final save.

The benchmark saved at 150,000, 175,000, 200,000, and 225,000 decode attempts, then resumed to 250,000. Initial save measures the first write. Update measures the write from 200,000 to 225,000. Read includes reconstructing the checkpoint. Resume also includes loading the executable and its symbols, continuing the analysis, and indexing the workspace. To measure the first update after reopening, the test copies the archive and records the write at 250,000 attempts with and without reusing the restored checkpoint. Timings are medians of three optimized runs with alternating order and a warm file cache. The test verifies checkpoint equality after reopening, resuming, and writing the resumed checkpoint.

Size and time columns show **JSON / previous incremental / current incremental**. The previous incremental implementation used buffered `miniz_oxide` gzip and in-place queue replay. The current implementation keeps the archive format and uses `zlib-rs` at level 2. The last column compares the two writer paths on current archives.

| Executable | Debug symbols | Size (MiB) | Initial save (ms) | Update (ms) | Read (ms) | Resume (ms) | First update after reopening, replay / reuse (ms) |
|---|---|---:|---:|---:|---:|---:|---:|
| Release | None | 67.37 / 5.56 / 4.73 | 253 / 188 / 157 | 407 / 70 / 56 | 211 / 285 / 205 | 524 / 695 / 540 | 315 / 88 |
| Release | Matching PDB | 67.67 / 5.69 / 4.87 | 246 / 195 / 163 | 351 / 87 / 55 | 210 / 331 / 207 | 536 / 722 / 525 | 305 / 89 |
| Debug | None | 81.47 / 7.07 / 6.23 | 331 / 209 / 187 | 465 / 81 / 73 | 260 / 329 / 253 | 698 / 809 / 691 | 373 / 110 |
| Debug | Matching PDB | 95.18 / 8.00 / 6.82 | 497 / 230 / 257 | 516 / 73 / 87 | 312 / 356 / 336 | 1,922 / 1,884 / 1,916 | 470 / 136 |

Current archives are 12–15% smaller than the previous incremental archives and occupy 7.0–7.7% of the JSON file size. Reusing the checkpoint made the first update after reopening 3.4–3.6× faster. Full resume improved in three cases. Debug with PDB took 31 ms longer to resume and 14 ms longer to append a regular update than the previous incremental implementation. The recovery tests also force a process exit during a transaction, verify that reopening restores the last committed checkpoint, and cover migration from older JSON saves.

To reproduce a run, point the benchmark at a built executable and its matching PDB. Use the same command with the debug artifacts for the second build. [Benchmark source](src/gui/session/journal/benchmark.rs)

```bat
set "XDDIS_BENCH_EXE=%CD%\target\release\xddis-gui.exe"
set "XDDIS_BENCH_PDB=%CD%\target\release\xddis_gui.pdb"
cargo test --locked --release --features gui --bin xddis-gui checkpoint_formats_on_large_binaries -- --ignored --nocapture --test-threads=1
```

## Analysis and decompilation

- [ ] **Improve type recovery without symbols.** Follow copies back through assignments and extend inference to untyped callees. Mark uncertain results in the inspector.
- [x] **Recover named calls with scalar prototypes.** Resolve Windows imports through their address table, use selected CRT prototypes on x64, and carry type evidence to unchanged forwarded registers and return values. Render direct calls with fixed integer and pointer signatures from PDB or DWARF.
- [x] **Resolve ELF x86-64 imports.** Bind GOT slots to versioned dynamic symbols, identify referenced PLT thunks, and expose import cross-references in search and listings. Recover selected glibc calls in stripped ELF files.
- [x] **Recover metadata from ELF program headers.** Read dynamic symbols and imported versions with or without a populated GNU hash table, resolve x86-64 PLT and GOT entries, and discover internal functions through validated GNU unwind index records when section headers are absent.
- [ ] **Migrate saved analysis after loader upgrades.** Retain validated decoder work when newly supported binary metadata adds function entry points to an existing workspace.
- [x] **Resolve AArch64 ELF imports.** Name calls and tail jumps through conventional, BTI, and PAC PLT entries. Track GOT pointers in decoded blocks and surface versioned targets in disassembly, IR, and cross-references.
- [x] **Resolve RISC-V ELF imports and find `main`.** Name RV32 and RV64 calls and tail jumps through PLT stubs and GOT slots. Verify `a0` passed to the versioned glibc startup import through direct, RELA, and RELR paths, including without section headers. Confirmed the startup callback and versioned imports in RV64 Debian GNU Hello and dynamic BusyBox.
- [x] **Recover stripped ELF application entry points.** Seed verified callbacks supplied to glibc `__libc_start_main` on x86-64 and AArch64, including relocation-backed GOT loads. Verify startup on Debian AArch64 BusyBox and schedule the new seed when resuming older checkpoints.
- [x] **Recover relocation-backed AArch64 calls.** Follow fixed pointers and indexed loads from immutable ELF data through RELA and RELR. Preserve guarded slots and clearly identify unguarded candidates. Verify BusyBox applet dispatch with and without section headers, and retain discovered targets through checkpoint recovery.
- [x] **Propagate AArch64 indirect-call bounds across functions.** Follow 32-bit selectors through helper returns, branch checks, and callee-saved registers. Label call-site-specific ranges and verify the BusyBox applet selector against its relocation-backed table.
- [ ] **Extend AArch64 selector proofs.** Track stack-spilled selectors, 64-bit index expressions, and multiple levels of caller context. Preserve per-index alternatives when a selector has gaps.
- [ ] **Extend call recovery.** Track stack arguments, vector register arguments, and variadic call sites. Resolve AArch64 linker veneers that branch onward to a PLT entry, propagate GOT provenance across joins, and resolve imports on other supported ELF architectures.
- [ ] **Support more optimized debug info.** Handle additional DWARF location expressions and PDB live ranges. Show when a variable moves between a register and the stack or is optimized out.
- [x] **Analyze guarded x86-64 jump tables.** Recover per-slot destinations for common relative and absolute tables in the graph, cross-references, and IR.
- [x] **Analyze guarded RISC-V jump tables.** Recover ordered cases, duplicate destinations, selector offsets, and the default branch for relative tables on RV32 and RV64. Validate ELF table permissions and preserve results through checkpoint resume. Render integer branch comparisons with explicit widths in the IR. On Debian's RV64 `busybox-static` 1.37.0-6+b9, recovery went from 0 to 33 tables with 1,167 slots. Removing section headers left 20 of those tables reachable, with identical destinations and default branches. [Debian test binary](https://packages.debian.org/trixie/riscv64/busybox-static/download)
- [ ] **Follow RISC-V switch values across blocks.** Recover table bases hoisted above the guard and dispatches reached through separate bounds checks. Validate across GCC and Clang builds with and without linker relaxation.
- [ ] **Recover more entry points in sectionless RISC-V ELF executables.** Identify function starts in binaries whose program headers lack `PT_GNU_EH_FRAME`, including statically linked programs.
- [x] **Analyze guarded AArch64 switches.** Recover Clang and GCC relative tables with byte, halfword, or word entries, including shifted and sign-extended offsets. Preserve selector offsets, repeated cases, the default destination, and checkpoint progress.
- [x] **Recover AArch64 switches in Windows and macOS binaries.** Verify table bytes against PE section permissions and loader fixups or Mach-O segment protections. Check selector labels, CFG, IR, and checkpoint resume on equivalent Clang-built PE and Mach-O fixtures, including a universal Mach-O slice.
- [x] **Recover AArch64 switch bases from fixed stack spills.** Follow full-width SP-relative writes through control-flow joins and frame adjustments. Verify switched destinations and checkpoint resume, and reject partial overwrites and possible aliases.
- [x] **Keep AArch64 switch cases that loop back.** Track indirect predecessors during discovery and confirm that the table base agrees on every path. Preserve the evidence in new checkpoints. Debian AArch64 BusyBox went from 23 to 29 recovered tables and from 953 to 1,056 case entries, with the same results after removing the ELF section headers.
- [x] **Follow more AArch64 scalar operations through switch dispatches.** Track registers and flags through shifted logical operations, multiply variants, and bit and byte reversals. End control flow at calls through the versioned glibc stack-check failure import. On Debian AArch64 BusyBox, recovered tables increased from 29 to 31 and case entries from 1,056 to 1,077, with and without ELF section headers.
- [ ] **Extend AArch64 stack provenance across calls.** Track frame-pointer aliases and stack addresses passed to callees before trying to recover table bases across calls or stores through another register.
- [x] **Render guarded jump tables as C switches.** Recover adjacent selector offsets, group case labels and use `break` at structured joins.
- [x] **Extend SVE, SME2, and x86 mask coverage.** Decode SVE vector-indexed gather and scatter and replicated loads, SME2 indexed multiply-add and dot products, and AVX-512 mask-register arithmetic, transfers, tests, and shifts.
- [x] **Recover structured loops with a shared exit.** Fold empty jump blocks in the C view and structure single-entry loops, including nested loops and address-linked `break` and `continue` statements.
- [x] **Recover counted loops and multiple exits.** Lift register and stack counters into `for` headers when the test and update are identifiable. Use structured exits that keep distinct exit paths and merge shared continuations.
- [x] **Recover scalar unrolling.** Identify contiguous access groups in strided single-block loops, fold adjacent additive reductions into indexed loops, and preserve address navigation.
- [x] **Recover multi-block access groups and SIMD loops.** Compare paths that complete an iteration, show vector width and stride, and keep early exits and scalar tails visible. Lift common packed integer operations and unsigned subtraction branches used by Clang.
- [x] **Lift floating-point SIMD and AVX-512 masks.** Show float and double lanes, fused operations, and mask merge, zeroing, and conditional memory access. Recover typed pointers where the observed accesses agree.
- [x] **Lift mixed-precision x86 SIMD loops.** Decode and show SSE, AVX, and AVX-512 conversions between single and double precision and common packed integer types. Preserve rounding, truncation, and per-lane masking. Count loop elements using the selected memory stream's recovered type.
- [x] **Lift x86 BMI1/BMI2 bit manipulation.** Show bit extraction, deposit, lowest-bit operations, and flag-preserving shifts and rotates. Recover selected zero and carry branches when the inputs and subsequent flag uses are known.
- [x] **Expand scalar bit operations on AArch64 and RISC-V.** Decode AArch64 bit and byte reversal, leading-bit counts, division, and variable shifts. Cover selected RISC-V Zba, Zbb, and Zbs operations on RV32 and RV64.
- [x] **Decode AArch64 bitfields and more RISC-V extensions.** Render common bitfield and extract aliases on AArch64. Cover RISC-V Zicond and selected Zbc, Zbkb, and Zbkx operations with RV32 and RV64 encoding checks.
- [x] **Lift RISC-V integer instructions.** Show base and compressed integer arithmetic, shifts, multiplication, division, and memory operations in the IR. Preserve sign and zero extension, memory accesses whose result is discarded, and original instruction addresses in text and JSON.
- [x] **Track RISC-V stack locations and saved values.** Normalize accesses from `sp`, the frame pointer, and copied or reloaded stack addresses to the entry stack pointer. Keep agreed offsets at joins, carry preserved register aliases through calls, and discard clobbered spill values. Show the locations in desktop IR, CLI IR, and JSON.
- [x] **Show RISC-V integer ABI observations.** List incoming register reads and intact stack inputs with their evidence addresses. Track writes through branches and report locally defined `a0` values at normal returns as candidates, including constants.
- [x] **Build RISC-V integer C pseudocode.** Use typed integer operations, ABI observations, and scalar DWARF signatures. Share control-flow structuring with x86 and render guarded switches, recovered code, and leaf returns with assembly address mapping.
- [x] **Recover RISC-V call arguments and results.** Use compatible scalar DWARF signatures and selected versioned glibc imports for RV32 and RV64 calls and tail calls. Preserve pointer types, RV64 return extension, and source navigation, and recover arguments forwarded unchanged by a wrapper without its own symbols.
- [x] **Recover RISC-V scalar arguments passed on the stack.** Decode the ninth and later integer or pointer arguments in DWARF signatures. Report constants and forwarded inputs through calls and tail calls. Require paths to agree before replacing a stack read with a value, and preserve the write address when folding private outgoing stores into C locals.
- [x] **Reconstruct RV32 64-bit integer arguments and returns.** Use register pairs, split arguments, and aligned stack pairs for fixed DWARF signatures. Report both halves in the IR and preserve paired results through calls and forwarding tail jumps.
- [x] **Support RV32E integer signatures.** Detect the ELF ILP32E flag, place arguments in six registers and four-byte-aligned stack slots, and honor the reduced ABI's call-clobber rules. Verify split arguments and tail calls in linked RV32EC code and retain the same layout after analysis resumes.
- [ ] **Extend RISC-V C value recovery across blocks.** Recover floating-point and aggregate arguments, follow expressions through joins, and use DWARF locations to name source locals.
- [x] **Recover immediate BMI flag consumers.** Turn supported `setcc` and register `cmovcc` instructions into C comparisons and conditional assignments after BMI operations.
- [x] **Simplify widened booleans.** Collapse adjacent `setcc` and `movzx` when the widening write replaces the same register. Show the comparison directly in the assignment or return.
- [x] **Reuse x86 register comparisons in successors.** Carry a final register-only compare or test across a single known incoming edge. Keep memory operands and competing flag sources on conservative paths.
- [x] **Propagate x86 register comparisons across joins and loops.** Merge equivalent `cmp` and `test` inputs, retain the status bits that survive on every incoming path, and use them in branches, boolean returns, and conditional moves. Cover partial flag writes, operand clobbers, calls, and outside entries with assembler cases.
- [ ] **Compose x86 conditions from multiple producers.** Track flags from arithmetic, floating-point comparisons, and constant flag writes. Combine conditions that read flags from separate instructions.
- [ ] **Recover more loop forms.** Handle more fully expanded operation patterns and several independent updates of the counter. Extend typed SIMD coverage to gathers, scatters, and additional conversion families.
- [ ] **Expand the built-in decoders.** Grow the AArch64 SVE/SME and x86 VEX/EVEX fixture sets alongside the Rust decoders. Prioritize remaining memory addressing modes, SME tile and indexed operations, and x86 conversion and permutation forms. Check exact operands, instruction lengths, and reserved encodings against assembler fixtures.
- [ ] **Build a type browser.** Show structures, enums, typedefs, and field offsets recovered from symbols. Let users apply a type to a local or argument and see the pseudocode update.
- [ ] **Measure output against real compiler fixtures.** Compile small C and C++ programs with MSVC, Clang, and GCC at multiple optimization levels. Track recovered function boundaries, structured branches, and argument types, alongside analysis time and memory use.

## Security and robustness

- [x] **Document private vulnerability reporting.** Describe the scope, reporting channels, and details to include in [SECURITY.md](SECURITY.md).
- [ ] **Fuzz untrusted inputs.** Exercise image parsing, debug symbols, and instruction decoding with small cross-architecture fixtures. Turn crashes, hangs, and unexpected resource growth into regression tests.
- [ ] **Exercise WebAssembly limits.** Cover malformed imports, memory growth, fuel exhaustion, and finding limits in the plugin runner. Report security issues using the process in [SECURITY.md](SECURITY.md).

## Longer-term ideas

- [x] **Add AArch64 and RISC-V disassembly.** Support native instruction rendering, control-flow graphs, and cross-references on AArch64 and RISC-V 32/64.
- [x] **Add initial LoongArch64 and eBPF disassembly.** Recognize common integer and memory instructions and classify branches, calls, and returns.
- [x] **Decode LoongArch64 scalar floating point.** Render arithmetic, comparisons, conversions, mixed-register moves, and floating-point loads and stores. Follow condition-register branches in the control-flow graph.
- [x] **Recover LoongArch64 PC-relative data references.** Track known register values within blocks for page-relative and extreme code-model addressing, including indexed integer and floating-point memory operands.
- [x] **Decode common LoongArch64 LSX and LASX instructions.** Cover vector arithmetic, comparisons, conversions, shifts, lane transfers, and memory operands. Recover references from PC-relative vector loads and stores. Check exact operands against 524 assembler cases and analyze LLVM-generated kernels in both vector modes.
- [ ] **Expand LoongArch64 vector support.** Cover more widening and narrowing arithmetic, permutations, and reductions. Lift vector effects into the IR so data-flow analysis can follow SIMD values.
- [x] **Support relocatable eBPF ELF files.** Map sections to synthetic addresses, resolve calls and data operands, and track relocated addresses through simple register operations and memory accesses. Verify compiler-generated sections, unresolved imports, and pause and resume with the original file bytes.
- [ ] **Expand eBPF metadata and data references.** Map relocatable DWARF addresses to synthetic sections, read BTF and BTF.ext, and follow pointers described by data-section relocations.
- [x] **Lift AArch64 scalar operations into the IR.** Emit integer arithmetic, bitfields, selects, scalar memory accesses, and branch predicates as structured effects. Preserve access widths, base writeback, and the original instruction addresses in text and JSON.
- [x] **Observe AArch64 integer inputs and return candidates.** Track incoming register and stack reads, fixed frame offsets across blocks, and writes to the primary integer result register. Keep paired transfer offsets and drop stale facts across calls, ambiguous writes, and decode gaps. Verify optimized ELF, PE, and Mach-O builds, including packed 32-bit stack arguments on macOS.
- [x] **Render scalar AArch64 C pseudocode.** Show observed inputs and return expressions, independent leaf stack slots, fixed scalar debug signatures, structured branches and loops, and switches with signed case values. Keep decode-gap navigation and address links for folded instructions.
- [x] **Render typed AArch64 calls and tail calls.** Use fixed scalar signatures from matching DWARF, PDB, or versioned glibc imports. Track arguments in registers and outgoing stack slots, preserve constants through joins only when they agree, and require restored SP and LR before treating a jump as a tail call.
- [x] **Simplify fixed AArch64 call frames in C.** Verify saved registers and SP at returns, omit standard frame records, and show isolated outgoing arguments as constants or variables. Keep explicit memory for pointer aliases and reads from a call's outgoing area. Verify compiler-generated ELF and PE prologues and authenticated link-register returns.
- [x] **Lift AArch64 scalar floating-point operations.** Decode 32- and 64-bit arithmetic, comparisons, selects, conversions, and scalar transfers. Track observed floating-point parameters and return candidates in IR, and recover C types and names for supported mixed signatures from DWARF and PDB. Verify nine optimized functions across ELF, PE, and Mach-O and compare the emitted C on ordinary values, NaNs, infinities, and signed zeros.
- [x] **Recover AArch64 scalar floating-point calls.** Use fixed DWARF and PDB signatures for mixed integer and floating-point arguments and results. Track register moves, stack overflow arguments, constants, and typed spills. Keep explicit memory effects when frame safety cannot be established.
- [x] **Lift AArch64 scalar half-precision floating point.** Decode FP16 arithmetic, conversions, register moves, and memory operands. Recover binary16 types in C, IR, and fixed DWARF or PDB signatures. Preserve rounding and scale in fixed-point conversions and retain conditional compare flag fallbacks.
- [x] **Lift AArch64 NEON operations.** Decode and lift selected packed arithmetic, bitwise operations, broadcasts, reductions, lane transfers, and vector loads and stores. Preserve scalar tails and shared SIMD register state in C. Recover fixed DWARF signatures for 128-bit vector register arguments and returns.
- [x] **Lift mixed-width AArch64 SIMD loops.** Preserve signedness, saturation, shifts, and upper-half updates in widening and narrowing arithmetic. Decode floating-point conversions in both vector loops and scalar tails, lane shuffles, and interleaved `LD2`–`LD4` and `ST2`–`ST4`. Verify optimized functions in ELF, PE, and Mach-O and compare the emitted C on loop boundaries and mixed numeric inputs.
- [x] **Recover typed AArch64 SIMD loop indices.** Turn verified single-block counter loops into indexed `for` loops. Rebase fixed-stride memory accesses on source parameters when their element sizes are known. Check successor register and condition flag uses, and preserve the first iteration of post-tested loops.
- [ ] **Recover AArch64 indices across loop blocks and tails.** Carry affine pointer expressions through local aliases and control-flow joins. Reuse the main loop's element index in its secondary vector loop and scalar tail when their start and end bounds are proven.
- [ ] **Extend AArch64 vector recovery.** Bind named debug locals to vector storage, recover vector types from CodeView, and extend call recovery to 64-bit vectors, stack-passed vectors, and homogeneous aggregates.
- [ ] **Extend AArch64 C recovery.** Bind debug locals to storage and extend call and return coverage to SIMD, variadic signatures, and aggregates.
- [ ] **Compare builds side by side.** Match functions by symbols and normalized instructions, highlight changed blocks, and leave ambiguous matches for manual review.
- [x] **Expose a versioned WebAssembly plugin API.** Let local modules read a selected function, its instructions, blocks, and cross-references and return address-linked findings. Run modules from the desktop catalog or CLI.
