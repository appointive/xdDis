use crate::{analysis::Analysis, decode::Flow, image::Mode};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fs::File, io::Read, path::Path, sync::OnceLock};
use wasmi::{
    Caller, Config, EnforcedLimits, Engine, Extern, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder, core::ValType,
};

mod input;
pub use input::PluginInput;

pub const API_VERSION: u32 = 1;
const HOST: &str = "xddis_v1";
const MANIFEST: &str = "xddis.plugin";
const MAX_MODULE_BYTES: usize = 1024 * 1024;
const MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
const MAX_FINDINGS: usize = 256;
const MAX_MESSAGE_BYTES: usize = 2048;
const FUEL: u64 = 4_000_000;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Manifest {
    pub api_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
}

impl Manifest {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.api_version == API_VERSION,
            "Plugin API version {} is unsupported. This build provides version {API_VERSION}.",
            self.api_version
        );
        let id = self.id.as_bytes();
        ensure!(
            (1..=48).contains(&id.len())
                && id[0].is_ascii_alphanumeric()
                && id.iter().all(|byte| byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || *byte == b'-'),
            "Plugin ID must use 1 to 48 lowercase ASCII letters, digits or hyphens and start with a letter or digit."
        );
        for (field, text, limit) in [
            ("name", &self.name, 64),
            ("version", &self.version, 32),
            ("description", &self.description, 300),
        ] {
            ensure!(
                !text.trim().is_empty()
                    && text.chars().count() <= limit
                    && !text.chars().any(char::is_control),
                "Invalid plugin {field}."
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Plugin {
    pub manifest: Manifest,
    module: Module,
}

impl Plugin {
    pub fn builtin() -> Result<Self> {
        Self::parse(include_bytes!("../examples/plugins/indirect-transfers.wat"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::read(path).map(|(plugin, _)| plugin)
    }

    pub fn read(path: &Path) -> Result<(Self, Vec<u8>)> {
        let read = || -> Result<_> {
            ensure!(
                std::fs::metadata(path)?.is_file(),
                "Choose a regular plugin file."
            );
            let mut bytes = Vec::new();
            File::open(path)?
                .take((MAX_MODULE_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            let plugin = Self::parse(&bytes)?;
            Ok((plugin, bytes))
        };
        read().with_context(|| format!("Could not load plugin {}", path.display()))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_MODULE_BYTES,
            "Plugin modules must be between 1 byte and 1 MiB."
        );
        static ENGINE: OnceLock<Engine> = OnceLock::new();
        let engine = ENGINE.get_or_init(|| {
            let mut config = Config::default();
            config
                .consume_fuel(true)
                .enforced_limits(EnforcedLimits::strict());
            Engine::new(&config)
        });
        let module = Module::new(engine, bytes).context("Invalid WebAssembly module")?;
        let mut sections = module
            .custom_sections()
            .filter(|section| section.name() == MANIFEST);
        let section = sections
            .next()
            .context("Missing xddis.plugin manifest section")?;
        ensure!(
            sections.next().is_none() && section.data().len() <= 4096,
            "Expected one xddis.plugin manifest of at most 4096 bytes."
        );
        let manifest: Manifest =
            serde_json::from_slice(section.data()).context("Invalid plugin manifest JSON")?;
        manifest.validate()?;
        validate_interface(&module)?;
        Ok(Self { manifest, module })
    }

    pub fn run(&self, input: PluginInput) -> Result<PluginOutput> {
        let engine = self.module.engine();
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_MEMORY_BYTES)
            .memories(1)
            .table_elements(4096)
            .tables(1)
            .instances(1)
            .build();
        let mut store = Store::new(
            engine,
            Host {
                input,
                limits,
                copied: false,
                output: PluginOutput::default(),
            },
        );
        store.limiter(|host| &mut host.limits);
        store.set_fuel(FUEL)?;
        let mut linker = Linker::new(engine);
        linker.func_wrap(HOST, "read_input", read_input)?;
        linker.func_wrap(HOST, "instruction_address", instruction_address)?;
        linker.func_wrap(HOST, "instruction_flow", instruction_flow)?;
        linker.func_wrap(HOST, "emit", emit)?;
        let instance = linker
            .instantiate(&mut store, &self.module)
            .context("Could not instantiate the plugin within its resource limits")?
            .ensure_no_start(&mut store)
            .context("Plugins must use the exported run function as their entry point")?;
        instance
            .get_typed_func::<(), ()>(&store, "run")?
            .call(&mut store, ())
            .context("Plugin execution stopped")?;
        Ok(store.into_data().output)
    }
}

fn validate_interface(module: &Module) -> Result<()> {
    use ValType::{I32, I64};

    ensure!(
        module
            .get_export("run")
            .as_ref()
            .and_then(|ty| ty.func())
            .is_some_and(|ty| ty.params().is_empty() && ty.results().is_empty()),
        "Export run with the signature () -> ()."
    );
    ensure!(
        module
            .get_export("memory")
            .is_some_and(|export| matches!(export, wasmi::ExternType::Memory(_))),
        "Export linear memory as memory."
    );
    for import in module.imports() {
        let signature: Option<(&[ValType], &[ValType])> = match (import.module(), import.name()) {
            (HOST, "read_input") => Some((&[I32, I32], &[I32])),
            (HOST, "instruction_address") => Some((&[I32], &[I64])),
            (HOST, "instruction_flow") => Some((&[I32], &[I32])),
            (HOST, "emit") => Some((&[I32, I64, I32, I32], &[I32])),
            _ => None,
        };
        ensure!(
            signature
                .zip(import.ty().func())
                .is_some_and(
                    |((params, results), ty)| ty.params() == params && ty.results() == results
                ),
            "Unsupported plugin import {}.{}",
            import.module(),
            import.name()
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub address: Option<u64>,
    pub message: String,
}

#[derive(Debug, Default, Serialize)]
pub struct PluginOutput {
    pub findings: Vec<Finding>,
    pub truncated: bool,
}

struct Host {
    input: PluginInput,
    limits: StoreLimits,
    copied: bool,
    output: PluginOutput,
}

fn read_input(mut caller: Caller<'_, Host>, pointer: i32, capacity: i32) -> i32 {
    let required = caller.data().input.json.len();
    let (Ok(start), Ok(capacity)) = (usize::try_from(pointer), usize::try_from(capacity)) else {
        return -1;
    };
    if capacity < required {
        return required as i32;
    }
    if caller.data().copied {
        return -1;
    }
    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory) else {
        return -1;
    };
    let (memory, host) = memory.data_and_store_mut(&mut caller);
    let Some(destination) = memory.get_mut(start..start + required) else {
        return -1;
    };
    destination.copy_from_slice(&host.input.json);
    host.copied = true;
    required as i32
}

fn instruction_address(caller: Caller<'_, Host>, index: i32) -> i64 {
    caller
        .data()
        .input
        .instructions
        .get(index as usize)
        .map_or(-1, |&(address, _)| address as i64)
}

fn instruction_flow(caller: Caller<'_, Host>, index: i32) -> i32 {
    match caller
        .data()
        .input
        .instructions
        .get(index as usize)
        .map(|&(_, flow)| flow)
    {
        Some(Flow::Next) => 0,
        Some(Flow::Call { target: Some(_) }) => 1,
        Some(Flow::Call { target: None }) => 2,
        Some(Flow::Jump { target: Some(_) }) => 3,
        Some(Flow::Jump { target: None }) => 4,
        Some(Flow::Conditional { .. }) => 5,
        Some(Flow::Return) => 6,
        Some(Flow::Stop) => 7,
        None => -1,
    }
}

fn emit(mut caller: Caller<'_, Host>, level: i32, address: i64, pointer: i32, length: i32) -> i32 {
    let severity = match level {
        0 => Severity::Info,
        1 => Severity::Warning,
        2 => Severity::Error,
        _ => return -1,
    };
    let address = (address != -1).then_some(address as u64);
    if address.is_some_and(|address| !caller.data().input.contains(address)) {
        return -1;
    }
    let (Ok(start), Ok(length)) = (usize::try_from(pointer), usize::try_from(length)) else {
        return -1;
    };
    if !(1..=MAX_MESSAGE_BYTES).contains(&length) {
        return -1;
    }
    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory) else {
        return -1;
    };
    let (memory, host) = memory.data_and_store_mut(&mut caller);
    if host.output.findings.len() == MAX_FINDINGS {
        host.output.truncated = true;
        return -1;
    }
    let Some(message) = memory
        .get(start..start + length)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return -1;
    };
    if message.trim().is_empty()
        || message
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    {
        return -1;
    }
    host.output.findings.push(Finding {
        severity,
        address,
        message: message.to_owned(),
    });
    0
}
