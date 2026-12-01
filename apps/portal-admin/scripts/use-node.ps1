# Dot-source this file to use the pinned runtime in the current PowerShell session.
$ErrorActionPreference = 'Stop'
$portalRoot = Split-Path -Parent $PSScriptRoot
$repositoryRoot = Split-Path -Parent (Split-Path -Parent $portalRoot)
$portalNodeVersion = (Get-Content -LiteralPath (Join-Path $repositoryRoot '.node-version') -Raw).Trim()
if ($portalNodeVersion -notmatch '^\d+\.\d+\.\d+$') { throw 'Versión Node inválida en .node-version' }
$portalArchiveName = "node-v$portalNodeVersion-win-x64.zip"
$portalRuntimeCache = Join-Path $repositoryRoot '.tmp/node-runtime'
$portalRuntime = Join-Path $portalRuntimeCache "node-v$portalNodeVersion-win-x64"
if (!(Test-Path -LiteralPath (Join-Path $portalRuntime 'node.exe'))) {
    New-Item -ItemType Directory -Path $portalRuntimeCache -Force | Out-Null
    $portalDownloadBase = "https://nodejs.org/dist/v$portalNodeVersion"
    $portalArchive = Join-Path $portalRuntimeCache $portalArchiveName
    $portalSums = (Invoke-WebRequest -Uri "$portalDownloadBase/SHASUMS256.txt").Content
    if ($portalSums -is [byte[]]) { $portalSums = [Text.Encoding]::UTF8.GetString($portalSums) }
    $portalSumLine = ($portalSums -split '\r?\n') | Where-Object { $_ -match ('^[0-9a-f]{64}\s+' + [regex]::Escape($portalArchiveName) + '$') }
    if (@($portalSumLine).Count -ne 1) { throw 'No se ha encontrado el checksum oficial de Node' }
    $portalExpectedHash = ($portalSumLine -split '\s+')[0]
    if (!(Test-Path -LiteralPath $portalArchive)) {
        Invoke-WebRequest -Uri "$portalDownloadBase/$portalArchiveName" -OutFile $portalArchive
    }
    if ((Get-FileHash -LiteralPath $portalArchive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $portalExpectedHash) {
        throw 'El checksum del runtime Node no coincide con el publicado por Node.js'
    }
    Expand-Archive -LiteralPath $portalArchive -DestinationPath $portalRuntimeCache -Force
}
$env:PATH = $portalRuntime + [IO.Path]::PathSeparator + $env:PATH
if ((& node --version).Trim() -ne "v$portalNodeVersion" -or (& npm --version).Trim() -ne '11.21.3') {
    throw 'El runtime no coincide con las versiones fijadas de Node/npm'
}
Write-Host "Node $portalNodeVersion y npm 11.21.3 disponibles en esta sesión."
