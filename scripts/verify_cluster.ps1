[CmdletBinding()]
param([string]$BashPath)
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

if (!$BashPath) { $BashPath = $env:AUTH_MONO_BASH }
if (!$BashPath) {
    # Windows includes a bash.exe WSL launcher in System32; it is not Git Bash
    # and starts in the Linux home directory rather than mounting this checkout.
    $gitCommand = Get-Command 'git.exe' -ErrorAction SilentlyContinue
    if ($gitCommand) {
        $gitRoot = Split-Path -Parent (Split-Path -Parent $gitCommand.Source)
        $gitBash = Join-Path $gitRoot 'bin/bash.exe'
        if (Test-Path -LiteralPath $gitBash -PathType Leaf) { $BashPath = $gitBash }
    }
}
if (!$BashPath -or !(Test-Path -LiteralPath $BashPath -PathType Leaf)) {
    throw 'La suite de clúster en Windows requiere Git for Windows Bash. Instala Git for Windows o define AUTH_MONO_BASH.'
}
if ($repoRoot -notmatch '^([A-Za-z]):\\(.*)$') {
    throw 'La suite de clúster necesita que el checkout esté en una unidad Windows con letra.'
}
$unixRoot = '/' + $Matches[1].ToLowerInvariant() + '/' + $Matches[2].Replace('\', '/')
& $BashPath '-c' 'cd -- "$1" && exec ./scripts/verify_cluster.sh' 'auth-mono-cluster' $unixRoot
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
