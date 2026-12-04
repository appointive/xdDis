# xdDis product ideas

xdDis provides static analysis for x86, AArch64, RISC-V, LoongArch64, and eBPF. The desktop app has disassembly, IR, C pseudocode for x86, control-flow graphs, cross-references, binary search, and a WebAssembly plugin catalog. The decompiler can use matching PDB and DWARF symbols.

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
- [ ] **Pin function tabs.** Keep frequently used functions visible at the start of the tab bar and offer a command to close unpinned tabs.
- [x] **Add a graph minimap.** Show the viewport and let users click or drag to move across control-flow graphs.
- [x] **Save named function and graph favorites.** Favorite a function or a graph block. A block favorite captures its zoom and pan. The workspace also restores the latest graph viewport for each visited function.
- [ ] **Make partial analysis actionable.** Show progress and the reason analysis stopped. Let users cancel or raise the instruction limit and continue from the current workspace.

## Analysis and decompilation

- [ ] **Improve type recovery without symbols.** Propagate types across assignments and call sites. Use known import signatures to infer parameter and return types, and mark uncertain results in the inspector.
- [ ] **Support more optimized debug info.** Handle additional DWARF location expressions and PDB live ranges. Show when a variable moves between a register and the stack or is optimized out.
- [x] **Analyze guarded x86-64 jump tables.** Recover per-slot destinations for common relative and absolute tables in the graph, cross-references, and IR.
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
- [x] **Recover immediate BMI flag consumers.** Turn supported `setcc` and register `cmovcc` instructions into C comparisons and conditional assignments after BMI operations.
- [x] **Simplify widened booleans.** Collapse adjacent `setcc` and `movzx` when the widening write replaces the same register. Show the comparison directly in the assignment or return.
- [x] **Reuse x86 register comparisons in successors.** Carry a final register-only compare or test across a single known incoming edge. Keep memory operands and competing flag sources on conservative paths.
- [ ] **Propagate x86 flags across more instructions and joins.** Reuse a known flag producer across several blocks or merge paths that preserve identical operands and flags.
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
- [ ] **Deepen LoongArch64 and eBPF coverage.** Add LoongArch64 vector instructions and support relocatable eBPF ELF sections and their relocations.
- [ ] **Extend pseudocode to AArch64.** Add an instruction lifter and recover arguments and stack variables using the AArch64 calling conventions on Windows, macOS, and Linux.
- [ ] **Compare builds side by side.** Match functions by symbols and normalized instructions, highlight changed blocks, and leave ambiguous matches for manual review.
- [x] **Expose a versioned WebAssembly plugin API.** Let local modules read a selected function, its instructions, blocks, and cross-references and return address-linked findings. Run modules from the desktop catalog or CLI.
