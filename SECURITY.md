# Security policy

## Reporting a vulnerability

Use the repository's **Security** tab and choose **Report a vulnerability** if private reporting is enabled. Otherwise, use an existing private maintainer contact. If neither is available, open a public issue asking for a private contact and keep the technical details private.

Include the xdDis version or commit, your operating system and architecture, the affected command or view, and the observed impact. If possible, share a minimal synthetic fixture or steps that reproduce the issue. Remove secrets, proprietary binaries, and personal data from attachments. Coordinate public disclosure with the maintainer so a fix can be prepared.

## Scope

- Crashes, hangs, excessive resource use, or unintended file access triggered by binary images or PDB and DWARF data.
- Sandbox escapes, unexpected access to host data, or failures of the execution and resource limits in WebAssembly plugins.
- Issues that expose private analysis data or allow unintended code execution in xdDis.

## Handling untrusted inputs

xdDis performs static analysis of input binaries. When you run a WebAssembly plugin, it receives a snapshot of the selected function through the plugin API. The plugin runner validates imports and limits execution fuel, guest memory, and output. Keep xdDis and its dependencies up to date when working with untrusted samples.

See [the plugin API and limits](docs/plugins.md) and the [security hardening backlog](IDEAS.md#security-and-robustness).
