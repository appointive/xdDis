use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use xddis::analysis::{self, Analysis, DEFAULT_INSTRUCTION_LIMIT, EdgeKind, Options};
use xddis::debug::DebugSymbols;
use xddis::decode::{Disassembler, Instruction, Syntax};
use xddis::decompile::{Abi, decompile_with_debug, lift_ir};
use xddis::image::{Format, Image, Mode};
use xddis::plugins::{Plugin, PluginInput, Severity};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the image layout, symbols, and imports.
    Info {
        #[command(flatten)]
        input: Input,
        #[arg(long, value_enum, default_value_t = Output::Text)]
        format: Output,
    },
    /// Decode instructions linearly from an address or a symbol.
    Disasm {
        #[command(flatten)]
        input: Input,
        /// Virtual address (0x-prefixed hex or decimal) or exact symbol name.
        #[arg(long)]
        at: Option<String>,
        /// Maximum number of instructions to print.
        #[arg(long, default_value = "64")]
        count: NonZeroUsize,
        #[arg(long, value_enum, default_value_t = AssemblySyntax::Intel)]
        syntax: AssemblySyntax,
        /// Compatibility spelling for the built-in decoder.
        #[arg(long, value_parser = ["builtin"], hide = true)]
        decoder: Option<String>,
    },
    /// Discover functions, basic blocks, and cross-references.
    Analyze {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        analysis: AnalysisArgs,
        #[arg(long, value_enum, default_value_t = Output::Text)]
        format: Output,
    },
    /// Show C pseudocode or low-level IR, using matching debug symbols if available.
    Decompile {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        analysis: AnalysisArgs,
        /// Virtual address or exact function name. Defaults to the image entry.
        #[arg(long)]
        at: Option<String>,
        /// Path to a matching PDB, ELF debug file, or dSYM bundle.
        #[arg(long, conflicts_with = "raw")]
        debug_symbols: Option<PathBuf>,
        /// Select C pseudocode, IR text, or structured IR JSON.
        #[arg(long, value_enum, default_value_t = DecompileOutput::C)]
        emit: DecompileOutput,
    },
    /// Show the control-flow graph from a function or an address.
    Cfg {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        analysis: AnalysisArgs,
        /// Function or address to start the graph from. Defaults to the image entry.
        #[arg(long)]
        at: Option<String>,
        #[arg(long, value_enum, default_value_t = GraphOutput::Text)]
        format: GraphOutput,
    },
    /// Find references to a virtual address or a symbol.
    Xrefs {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        analysis: AnalysisArgs,
        /// Target virtual address, exact symbol name, or imported symbol with optional version.
        #[arg(long)]
        to: String,
    },
    /// Run a WebAssembly analysis plugin on one function.
    Plugin {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        analysis: AnalysisArgs,
        /// Path to a WebAssembly module in .wasm or .wat form.
        #[arg(long)]
        module: PathBuf,
        /// Virtual address or exact function name. Defaults to the image entry.
        #[arg(long)]
        at: Option<String>,
        #[arg(long, value_enum, default_value_t = Output::Text)]
        format: Output,
    },
}

#[derive(Args)]
struct Input {
    /// Path to the binary image.
    file: PathBuf,
    /// Interpret the file as raw machine code of the given architecture.
    #[arg(long, value_enum)]
    raw: Option<ArchitectureArg>,
    /// Select a universal Mach-O slice or require an architecture for a thin binary.
    #[arg(long, value_enum, conflicts_with = "raw")]
    arch: Option<ArchitectureArg>,
    /// Map raw bytes at this virtual address. Defaults to zero.
    #[arg(long, requires = "raw", value_parser = parse_address)]
    base: Option<u64>,
}

impl Input {
    fn load<'a>(&self, bytes: &'a [u8]) -> Result<Image<'a>> {
        match self.raw {
            Some(mode) => Image::raw(bytes, mode.into(), self.base.unwrap_or(0)),
            None => Image::parse_as(bytes, self.arch.map(Mode::from)),
        }
        .with_context(|| format!("could not load {}", self.file.display()))
    }
}

#[derive(Args)]
struct AnalysisArgs {
    /// Add a starting address or symbol. Can be repeated.
    #[arg(long = "entry")]
    entries: Vec<String>,
    /// Stop after decoding this many instructions.
    #[arg(long, default_value_t = NonZeroUsize::new(DEFAULT_INSTRUCTION_LIMIT).unwrap())]
    max_instructions: NonZeroUsize,
    #[arg(long, value_enum, default_value_t = AssemblySyntax::Intel)]
    syntax: AssemblySyntax,
}

impl AnalysisArgs {
    fn run(&self, image: &Image<'_>, first: Option<u64>) -> Result<Analysis> {
        let mut entries: Vec<_> = first.into_iter().collect();
        for entry in &self.entries {
            entries.push(image.resolve(entry)?);
        }
        analysis::analyze(
            image,
            &entries,
            Options {
                syntax: self.syntax.into(),
                max_instructions: self.max_instructions.get(),
            },
        )
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ArchitectureArg {
    X86,
    X64,
    #[value(name = "aarch64", alias = "arm64")]
    Arm64,
    #[value(name = "riscv32", alias = "rv32")]
    RiscV32,
    #[value(name = "riscv64", alias = "rv64")]
    RiscV64,
    #[value(name = "loongarch64", alias = "la64")]
    LoongArch64,
    #[value(name = "ebpf", alias = "bpf")]
    Ebpf,
}

impl From<ArchitectureArg> for Mode {
    fn from(value: ArchitectureArg) -> Self {
        match value {
            ArchitectureArg::X86 => Self::X86,
            ArchitectureArg::X64 => Self::X64,
            ArchitectureArg::Arm64 => Self::Arm64,
            ArchitectureArg::RiscV32 => Self::RiscV32,
            ArchitectureArg::RiscV64 => Self::RiscV64,
            ArchitectureArg::LoongArch64 => Self::LoongArch64,
            ArchitectureArg::Ebpf => Self::Ebpf,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum AssemblySyntax {
    Intel,
    Att,
}

impl From<AssemblySyntax> for Syntax {
    fn from(value: AssemblySyntax) -> Self {
        match value {
            AssemblySyntax::Intel => Self::Intel,
            AssemblySyntax::Att => Self::Att,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Output {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum GraphOutput {
    Text,
    Dot,
}

#[derive(Clone, Copy, ValueEnum)]
enum DecompileOutput {
    C,
    Ir,
    IrJson,
}

#[derive(Serialize)]
struct JsonReport<'a, 'data> {
    schema_version: u32,
    image: &'a Image<'data>,
    analysis: &'a Analysis,
}

fn main() -> ExitCode {
    let mut out = BufWriter::new(io::stdout().lock());
    let result = run(Cli::parse(), &mut out).and_then(|()| out.flush().map_err(Into::into));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error)
            if error.chain().any(|error| {
                error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
                    || error
                        .downcast_ref::<serde_json::Error>()
                        .is_some_and(|error| {
                            error.io_error_kind() == Some(io::ErrorKind::BrokenPipe)
                        })
            }) =>
        {
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = out.flush();
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli, out: &mut impl Write) -> Result<()> {
    let input = match &cli.command {
        Command::Info { input, .. }
        | Command::Disasm { input, .. }
        | Command::Analyze { input, .. }
        | Command::Decompile { input, .. }
        | Command::Cfg { input, .. }
        | Command::Xrefs { input, .. }
        | Command::Plugin { input, .. } => input,
    };
    let bytes = fs::read(&input.file)
        .with_context(|| format!("could not read {}", input.file.display()))?;
    let mut image = input.load(&bytes)?;
    for warning in &image.warnings {
        eprintln!("warning: {}", printable(warning));
    }

    match cli.command {
        Command::Info {
            format: Output::Json,
            ..
        } => write_json(out, &image),
        Command::Info { .. } => show_image(out, &image),
        Command::Disasm {
            at, count, syntax, ..
        } => {
            let address = start(&image, at.as_deref())?;
            disassemble(out, &image, address, count.get(), syntax.into())
        }
        Command::Analyze {
            analysis, format, ..
        } => {
            let report = analysis.run(&image, None)?;
            warn_if_limited(&report);
            match format {
                Output::Text => show_analysis(out, &report),
                Output::Json => write_json(
                    out,
                    &JsonReport {
                        schema_version: 1,
                        image: &image,
                        analysis: &report,
                    },
                ),
            }
        }
        Command::Decompile {
            input,
            analysis,
            at,
            debug_symbols,
            emit,
        } => {
            ensure!(
                !matches!(emit, DecompileOutput::C) || image.mode.supports_pseudocode(),
                "C pseudocode is available for x86, x86-64, AArch64 and RISC-V (selected {})",
                image.mode.label()
            );
            let symbols = if matches!(image.format, Format::Raw) {
                None
            } else {
                match DebugSymbols::load_for_mode(
                    &input.file,
                    &bytes,
                    debug_symbols.as_deref(),
                    image.mode,
                ) {
                    Ok(symbols) => symbols,
                    Err(error) if debug_symbols.is_none() => {
                        eprintln!("warning: {}", printable(&format!("{error:#}")));
                        None
                    }
                    Err(error) => return Err(error),
                }
            };
            if let Some(symbols) = &symbols {
                symbols.apply(&mut image);
            }
            let address = match symbols.as_ref().zip(at.as_deref()) {
                Some((symbols, name)) => symbols
                    .address(name)?
                    .filter(|&address| image.code_at(address).is_some()),
                None => None,
            };
            let address = match address {
                Some(address) => address,
                None => start(&image, at.as_deref())?,
            };
            let report = analysis.run(&image, Some(address))?;
            warn_if_limited(&report);
            let abi = Abi::for_image(image.format, image.mode);
            if !matches!(emit, DecompileOutput::C) {
                let ir = lift_ir(&report, image.mode, address, abi, symbols.as_ref())
                    .with_context(|| format!("no basic block could be decoded at {address:#x}"))?;
                if matches!(emit, DecompileOutput::IrJson) {
                    return write_json(out, &ir);
                }
                write!(out, "{ir}")?;
                return Ok(());
            }
            let result = decompile_with_debug(&report, image.mode, address, abi, symbols.as_ref())
                .with_context(|| format!("no basic block could be decoded at {address:#x}"))?;
            write!(out, "{result}")?;
            Ok(())
        }
        Command::Cfg {
            analysis,
            at,
            format,
            ..
        } => {
            let address = start(&image, at.as_deref())?;
            let report = analysis.run(&image, Some(address))?;
            warn_if_limited(&report);
            if !report.blocks.contains_key(&address) {
                bail!("no basic block could be decoded at {address:#x}");
            }
            match format {
                GraphOutput::Text => show_graph(out, &report, address),
                GraphOutput::Dot => write_dot(out, &report, address),
            }
        }
        Command::Xrefs { analysis, to, .. } => {
            let targets = match image.resolve(&to) {
                Ok(target) => vec![target],
                Err(error) => {
                    if image.symbols().iter().any(|symbol| symbol.name == to) {
                        return Err(error);
                    }
                    let slots: Vec<_> = image
                        .import_slots
                        .iter()
                        .filter(|(_, import)| import.name == to || import.display_name() == to)
                        .map(|(&address, _)| address)
                        .collect();
                    if slots.is_empty() {
                        return Err(error);
                    }
                    slots
                }
            };
            let report = analysis.run(&image, None)?;
            warn_if_limited(&report);
            for target in targets {
                let references = report.references_to(target);
                if references.is_empty() {
                    writeln!(out, "No references found to {target:#x}.")?;
                }
                for reference in references {
                    writeln!(
                        out,
                        "{:#018x}  {:<6}  {:#018x}  {}",
                        reference.source,
                        reference.kind.label(),
                        reference.target,
                        report.instructions[&reference.source].text
                    )?;
                }
            }
            Ok(())
        }
        Command::Plugin {
            analysis,
            module,
            at,
            format,
            ..
        } => {
            let plugin = Plugin::load(&module)?;
            let address = start(&image, at.as_deref())?;
            let report = analysis.run(&image, Some(address))?;
            warn_if_limited(&report);
            let input = PluginInput::for_function(&report, image.mode, address)?;
            let result = plugin.run(input)?;
            if matches!(format, Output::Json) {
                return write_json(out, &result);
            }
            writeln!(
                out,
                "{} on {} at {address:#x}",
                printable(&plugin.manifest.name),
                printable(&report.functions[&address].name)
            )?;
            for finding in &result.findings {
                let severity = match finding.severity {
                    Severity::Info => "info",
                    Severity::Warning => "warning",
                    Severity::Error => "error",
                };
                let address = finding
                    .address
                    .map_or_else(String::new, |address| format!("  {address:#x}"));
                writeln!(
                    out,
                    "  {severity}{address}  {}",
                    printable(&finding.message)
                )?;
            }
            if result.findings.is_empty() {
                writeln!(out, "  No findings.")?;
            }
            if result.truncated {
                writeln!(out, "  The plugin reached its findings limit.")?;
            }
            Ok(())
        }
    }
}

fn parse_address(text: &str) -> Result<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(text.parse()?)
    }
}

fn start(image: &Image<'_>, query: Option<&str>) -> Result<u64> {
    match query {
        Some(query) => image.resolve(query),
        None => image
            .default_start()
            .context("image has no file-backed executable bytes"),
    }
}

fn warn_if_limited(report: &Analysis) {
    if report.instruction_limit_reached {
        eprintln!("warning: instruction limit reached; analysis is partial");
    }
}

fn write_json(out: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)?;
    Ok(())
}

fn show_image(out: &mut impl Write, image: &Image<'_>) -> Result<()> {
    let format = match image.format {
        Format::Elf if image.is_relocatable() => "relocatable ELF",
        Format::Elf => "ELF",
        Format::Pe => "PE",
        Format::MachO => "Mach-O",
        Format::Raw => "raw",
    };
    let entry = image
        .entry
        .map_or_else(|| "none".into(), |address| format!("{address:#x}"));
    writeln!(
        out,
        "{format} / {}   base {:#x}   entry {entry}",
        image.mode.label(),
        image.base
    )?;
    if let Some(main) = &image.runtime_main {
        writeln!(
            out,
            "  Application entry {:#x} (callback passed at {:#x})",
            main.address, main.transfer
        )?;
    }
    writeln!(out, "\nRegions")?;
    for region in image.regions() {
        let access = if region.executable { "exec" } else { "data" };
        writeln!(
            out,
            "  {:#018x}  {:#010x}  {access}  {}",
            region.address,
            region.size,
            printable(&region.name)
        )?;
    }
    writeln!(out, "\nSymbols ({})", image.symbols().len())?;
    for symbol in image.symbols() {
        let kind = if symbol.function { "code" } else { "data" };
        writeln!(
            out,
            "  {:#018x}  {kind}  {}",
            symbol.address,
            printable(&symbol.name)
        )?;
    }
    writeln!(out, "\nImports ({})", image.imports.len())?;
    for import in &image.imports {
        writeln!(
            out,
            "  {:<24} {}",
            printable(&import.library),
            printable(&import.display_name())
        )?;
    }
    if !image.unwind_starts.is_empty() {
        writeln!(out, "\nUnwind entries ({})", image.unwind_starts.len())?;
    }
    if !image.function_starts.is_empty() {
        writeln!(
            out,
            "\nMach-O function starts ({})",
            image.function_starts.len()
        )?;
    }
    Ok(())
}

fn show_analysis(out: &mut impl Write, report: &Analysis) -> Result<()> {
    writeln!(
        out,
        "{} functions, {} blocks, {} instructions, {} references, {} decode issues",
        report.functions.len(),
        report.blocks.len(),
        report.instructions.len(),
        report.references.len(),
        report.issues.len()
    )?;
    writeln!(out)?;
    for (address, function) in &report.functions {
        let state = if report.blocks.contains_key(address) {
            ""
        } else {
            "  (not decoded)"
        };
        writeln!(
            out,
            "  {address:#018x}  {}{state}",
            printable(&function.name)
        )?;
    }
    Ok(())
}

fn disassemble(
    out: &mut impl Write,
    image: &Image<'_>,
    start: u64,
    count: usize,
    syntax: Syntax,
) -> Result<()> {
    ensure!(
        syntax.supported_by(image.mode),
        "AT&T syntax is available for x86 and x86-64"
    );
    let bytes = image
        .code_at(start)
        .with_context(|| format!("address {start:#x} has no file-backed executable bytes"))?;
    let mut decoder = Disassembler::new(image.mode, syntax);
    let mut address = start;
    let mut remaining = bytes;
    for _ in 0..count {
        if remaining.is_empty() {
            break;
        }
        let instruction = image.decode_at(&mut decoder, address)?;
        write_instruction(out, &instruction, "")?;
        remaining = &remaining[instruction.bytes.len()..];
        address = instruction.end();
    }
    Ok(())
}

fn write_instruction(
    out: &mut impl Write,
    instruction: &Instruction,
    indent: &str,
) -> io::Result<()> {
    let mut bytes = String::new();
    for byte in &instruction.bytes {
        let _ = write!(bytes, "{byte:02x} ");
    }
    writeln!(
        out,
        "{indent}{:#018x}  {:<45}  {}",
        instruction.address, bytes, instruction.text
    )
}

fn show_graph(out: &mut impl Write, report: &Analysis, start: u64) -> Result<()> {
    let reachable = report.listing_blocks(start);
    writeln!(
        out,
        "{} at {start:#x} ({} blocks)",
        printable(&report.functions[&start].name),
        reachable.len()
    )?;
    for address in &reachable {
        let block = &report.blocks[address];
        writeln!(out, "\nBlock {address:#x}")?;
        if let Some(gap) = report
            .issues
            .get(address)
            .and_then(|issue| issue.recovery_label(*address))
        {
            writeln!(out, "  {gap}")?;
        }
        for instruction in report.block_instructions(block) {
            write_instruction(out, instruction, "  ")?;
            if let Some(call) = report.indirect_calls.get(&instruction.address) {
                writeln!(out, "    {}", call.label())?;
            }
            if let Some(table) = report.jump_tables.get(&instruction.address) {
                writeln!(out, "    {}", table.label())?;
            }
        }
        for edge in &block.successors {
            let external = if reachable.contains(&edge.target) {
                ""
            } else {
                " (outside graph)"
            };
            writeln!(
                out,
                "  {} -> {:#x}{external}",
                edge.kind.label(),
                edge.target
            )?;
        }
    }
    Ok(())
}

fn write_dot(out: &mut impl Write, report: &Analysis, start: u64) -> Result<()> {
    let reachable = report.listing_blocks(start);
    writeln!(out, "digraph cfg {{")?;
    writeln!(out, "  node [shape=box, fontname=\"monospace\"];")?;
    for address in &reachable {
        let block = &report.blocks[address];
        let name = report
            .functions
            .get(address)
            .map(|function| function.name.as_str());
        write!(out, "  n{address:x} [label=\"")?;
        if let Some(name) = name {
            write!(out, "{}\\l", dot_escape(name))?;
        }
        if let Some(gap) = report
            .issues
            .get(address)
            .and_then(|issue| issue.recovery_label(*address))
        {
            write!(out, "{}\\l", dot_escape(&gap))?;
        }
        for instruction in report.block_instructions(block) {
            write!(
                out,
                "{:#x}  {}\\l",
                instruction.address,
                dot_escape(&instruction.text)
            )?;
            if let Some(call) = report.indirect_calls.get(&instruction.address) {
                write!(out, "{}\\l", dot_escape(&call.label()))?;
            }
            if let Some(table) = report.jump_tables.get(&instruction.address) {
                write!(out, "{}\\l", dot_escape(&table.label()))?;
            }
        }
        writeln!(out, "\"];")?;
    }
    let mut external_nodes = std::collections::BTreeSet::new();
    for address in &reachable {
        for edge in &report.blocks[address].successors {
            let target = edge.target;
            let external = !reachable.contains(&target);
            if external && external_nodes.insert(target) {
                let label = report
                    .functions
                    .get(&target)
                    .map(|function| format!("{target:#x} {}", dot_escape(&function.name)))
                    .unwrap_or_else(|| format!("{target:#x}"));
                writeln!(out, "  n{target:x} [label=\"{label}\", style=dashed];")?;
            }
            let style = if external || edge.kind == EdgeKind::Recovery {
                ", style=dashed"
            } else {
                ""
            };
            writeln!(
                out,
                "  n{address:x} -> n{target:x} [label=\"{}\"{style}];",
                edge.kind.label()
            )?;
        }
    }
    writeln!(out, "}}")?;
    Ok(())
}

fn dot_escape(text: &str) -> String {
    printable(text).replace('\\', "\\\\").replace('"', "\\\"")
}

fn printable(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            output.extend(character.escape_default());
        } else {
            output.push(character);
        }
    }
    output
}
