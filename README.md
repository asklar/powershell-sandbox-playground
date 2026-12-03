# PowerShell analysis playground

[Open the playground](https://asklar.github.io/powershell-sandbox-playground/).

Browser-only static PowerShell analysis using the Airbus parser and shared Rust
analyzer. Inspect calls and resource requirements, generate MXC configurations,
and download capability plans describing requirements that MXC cannot encode.

## Privacy and scope

Analysis runs in a WebAssembly browser worker. Submitted scripts are analyzed,
never executed. Scripts, context, results, and run history stay in browser memory;
downloads are explicit. GitHub receives ordinary website asset requests and
connection metadata.

Unknown behavior and incomplete analysis block a complete configuration.
Partial configurations do not cover the missing capabilities. Independent
fixture checks and a browser-artifact model-coverage assessment are unavailable.
Execution details identify the exact running build and its limits.

## Repository contents

`site` contains the reviewed built website and its complete release manifest.
The deployment workflow verifies that snapshot before publishing it to Pages.
This repository contains no private source checkout or source history.

Third-party notices are included in
[`site/licenses/third-party.txt`](site/licenses/third-party.txt).
