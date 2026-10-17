[CmdletBinding()]
param([string]$NodeDirectory)
$ErrorActionPreference = 'Stop'
$testRoot = Split-Path -Parent $PSScriptRoot
$originalPath = $env:PATH
$originalPort = $env:AUTH_E2E_PORT
function Invoke-TestNative([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE" }
}
Push-Location $testRoot
try {
    if ($NodeDirectory) { $env:PATH = (Resolve-Path -LiteralPath $NodeDirectory).Path + ';' + $env:PATH }
    $nodeVersion = & node --version
    if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 20) {
        throw 'Browser tests require Node.js 20 or newer. Use -NodeDirectory to select an installed runtime.'
    }
    Invoke-TestNative '.\mvnw.cmd' @('-B','-ntp','test-compile','dependency:build-classpath','-Dmdep.includeScope=test','-Dmdep.outputFile=target/e2e-classpath.txt')
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { $env:AUTH_E2E_PORT = [string]$listener.LocalEndpoint.Port } finally { $listener.Stop() }
    Push-Location (Join-Path $testRoot 'e2e')
    try {
        Invoke-TestNative 'npm.cmd' @('ci','--no-audit','--no-fund')
        Invoke-TestNative 'npx.cmd' @('--no-install','playwright','install','chromium')
        Invoke-TestNative 'npm.cmd' @('test')
        Invoke-TestNative 'npm.cmd' @('audit','--package-lock-only','--audit-level=low','--registry=https://registry.npmjs.org')
    } finally { Pop-Location }
} finally {
    $env:PATH = $originalPath
    $env:AUTH_E2E_PORT = $originalPort
    Pop-Location
}
