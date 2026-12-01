[CmdletBinding()]
param(
    [string]$NodeDirectory,
    [switch]$Passkeys
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$serverRoot = Join-Path $repoRoot 'apps/auth-server'
$originalPath = $env:PATH
$saved = @{}
foreach ($name in @('AUTH_E2E_PORT','AUTH_E2E_PASSKEYS','AUTH_E2E_PASSKEY_KEYSTORE','AUTH_E2E_TOKEN_FORMAT','AUTH_MONO_E2E_PROFILE')) {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
function Invoke-TestNative([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE" }
}
function Get-FreeLoopbackPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { return [string]$listener.LocalEndpoint.Port } finally { $listener.Stop() }
}
Push-Location $repoRoot
try {
    if ($NodeDirectory) { $env:PATH = (Resolve-Path -LiteralPath $NodeDirectory).Path + ';' + $env:PATH }
    $nodeVersion = & node --version
    if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 26) {
        throw 'Browser tests require Node.js 26.14 or newer. Use -NodeDirectory to select the pinned runtime.'
    }
    $npmVersion = & npm.cmd --version
    if ($LASTEXITCODE -ne 0 -or $npmVersion -notmatch '^11\.') { throw 'Browser tests require npm 11.21.3.' }
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot 'node_modules/.package-lock.json'))) {
        Invoke-TestNative 'npm.cmd' @('ci','--no-audit','--no-fund')
    }
    Invoke-TestNative 'npm.cmd' @('exec','--workspace','@construk/auth-e2e','--','playwright','install','chromium')
    Invoke-TestNative (Join-Path $repoRoot 'mvnw.cmd') @('-f',(Join-Path $serverRoot 'pom.xml'),'-B','-ntp','test-compile','dependency:build-classpath','-Dmdep.includeScope=test',('-Dmdep.outputFile=' + (Join-Path $serverRoot 'target/e2e-classpath.txt')))

    if ($Passkeys) {
        $temporaryDirectory = Join-Path $repoRoot '.tmp'
        New-Item -ItemType Directory -Force -Path $temporaryDirectory | Out-Null
        $env:AUTH_E2E_PASSKEY_KEYSTORE = Join-Path $temporaryDirectory 'passkey-e2e.p12'
        if (-not (Test-Path -LiteralPath $env:AUTH_E2E_PASSKEY_KEYSTORE)) {
            $keytool = (Get-Command 'keytool.exe' -ErrorAction Stop).Source
            Invoke-TestNative $keytool @('-genkeypair','-alias','passkey-e2e','-keyalg','RSA','-keysize','2048','-validity','3650','-dname','CN=localhost','-ext','SAN=dns:localhost','-storetype','PKCS12','-keystore',$env:AUTH_E2E_PASSKEY_KEYSTORE,'-storepass','fixture-only','-keypass','fixture-only','-noprompt')
        }
        $env:AUTH_E2E_PASSKEYS = 'true'
        foreach ($format in @('OPAQUE','JWT')) {
            $env:AUTH_E2E_TOKEN_FORMAT = $format
            $env:AUTH_E2E_PORT = Get-FreeLoopbackPort
            $env:AUTH_MONO_E2E_PROFILE = 'passkeys'
            Invoke-TestNative 'npm.cmd' @('run','--workspace','@construk/auth-e2e','test','--','--project=passkeys')
        }
    } else {
        $env:AUTH_E2E_PORT = Get-FreeLoopbackPort
        $env:AUTH_MONO_E2E_PROFILE = 'browser-fixture'
        Invoke-TestNative 'npm.cmd' @('run','--workspace','@construk/auth-e2e','test','--','--project=browser-fixture')
    }
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    $env:PATH = $originalPath
    Pop-Location
}
