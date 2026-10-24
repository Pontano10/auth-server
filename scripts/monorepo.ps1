[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$CommandArguments
)

$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'monorepo.mjs'
$node = Get-Command node -ErrorAction Stop
if ([string]::IsNullOrWhiteSpace($Command)) { $Command = '--help' }
& $node.Source $scriptPath $Command @CommandArguments
exit $LASTEXITCODE
