# xdDis plugin API v1

Plugins are WebAssembly modules that receive a read-only snapshot of a selected function and emit findings. The [bundled Indirect Transfers module](../examples/plugins/indirect-transfers.wat) shows how to iterate over instructions and attach findings to addresses.

## Run a plugin

In the desktop app, open **Plugins** with `Ctrl+Shift+X`. Install a local `.wat` or `.wasm` file, select a function in the Explorer, then choose **Run on Function**. Findings with addresses open the corresponding instruction. Use the copy button in **Findings** to copy JSON.

The catalog stores local copies under `%LOCALAPPDATA%\xdDis\plugins` on Windows, `~/Library/Application Support/xdDis/plugins` on macOS, and `$XDG_DATA_HOME/xdDis/plugins` or `~/.local/share/xdDis/plugins` on Linux. Set `XDDIS_PLUGIN_DIR` to override the folder. **Uninstall** removes the catalog copy. Plugin IDs are unique within the catalog.

Use the CLI to run a module directly from disk. This also works with the bundled example source.

```powershell
xddis plugin program.exe --module examples/plugins/indirect-transfers.wat --at entry --format json
```

`--at` accepts a function name or virtual address and defaults to the image entry. The CLI also supports `--arch`, `--raw`, `--base`, and `--max-instructions` for plugin runs.

## Package a module

Embed a UTF-8 JSON manifest in one WebAssembly custom section named `xddis.plugin`. A `.wat` module can declare it like this.

```wat
(@custom "xddis.plugin" "{\"api_version\":1,\"id\":\"my-analysis\",\"name\":\"My Analysis\",\"version\":\"1.0.0\",\"description\":\"Summarize the selected function.\"}")
```

`id` starts with a lowercase ASCII letter or digit and can also contain hyphens. Use up to 48 characters. To install a modified copy of the bundled example, give it a different ID.

Export `memory` as linear memory and `run` as a function with no parameters or results. Use `run` as the module entry point. The `xddis_v1` namespace provides the entire host interface. A module can import the functions it needs.

| Import | Signature | Behavior |
| --- | --- | --- |
| `read_input` | `(i32 pointer, i32 capacity) -> i32` | Returns the required size if the buffer is too small. With enough space, copies the UTF-8 JSON once and returns the size. A second copy or an invalid buffer returns `-1`. |
| `instruction_address` | `(i32 index) -> i64` | Returns the address bits for the zero-based instruction index, or `-1` at the end. |
| `instruction_flow` | `(i32 index) -> i32` | Returns the flow code for the zero-based instruction index, or `-1` at the end. |
| `emit` | `(i32 severity, i64 address, i32 pointer, i32 length) -> i32` | Adds one UTF-8 message. Use `-1` for a finding without an address. Returns `0` on success and `-1` if validation fails or the finding limit is reached. |

Flow codes are `0` next instruction, `1` call with a resolved target, `2` call with an unresolved target, `3` jump with a resolved target, `4` jump with an unresolved target, `5` conditional branch, `6` return, and `7` execution stop. Severity codes are `0` info, `1` warning, and `2` error.

## Snapshot and results

The snapshot contains `api_version`, `architecture`, `entry`, `name`, `analysis_is_partial`, `blocks`, `instructions`, and `references`. Instructions appear in ascending virtual address order. Each one contains `address`, `bytes`, `text`, `flow`, and `memory_target`. References include those originating from instructions in the function and incoming references to its entry. Use an integer type that can represent unsigned 64-bit addresses when decoding the JSON.

Results contain `findings` and `truncated`. Each finding has `severity`, `address` (an instruction address or `null`), and `message`.

Each run gets a fresh WebAssembly instance and a fixed execution budget. Limits include 1 MiB per module file, 16 MiB of guest memory, 4 MiB per snapshot, 8,192 instructions, 32,768 references, and 256 findings of up to 2,048 UTF-8 bytes each. Tool authors can use the `truncated` flag to detect attempts to exceed the output limit.
