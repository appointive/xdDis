#Requires -Version 7.0
param(
    [Parameter(ValueFromRemainingArguments)]
    [string[]] $CargoOptions
)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    if ($CargoOptions) {
        & cargo build-xddis -- @CargoOptions
    } else {
        & cargo build-xddis
    }
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
