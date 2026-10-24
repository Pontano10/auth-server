[CmdletBinding()]
param([string]$NodeDirectory)
$ErrorActionPreference = 'Stop'
$interopRoot = Split-Path -Parent $PSScriptRoot
$interopServer = Join-Path $interopRoot 'apps/auth-server'
$interopTarget = Join-Path $interopServer 'target'
$interopOriginalPath = $env:PATH
$interopOriginalCa = $env:NODE_EXTRA_CA_CERTS
$interopOriginalTls = $env:NODE_TLS_REJECT_UNAUTHORIZED
$reports = [System.Collections.Generic.List[string]]::new()
function Invoke-InteropNative([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Independent OIDC verification failed. Inspect its private logs and reports.' }
}
Push-Location $interopRoot
try {
    if ($NodeDirectory) { $env:PATH = (Resolve-Path -LiteralPath $NodeDirectory).Path + ';' + $env:PATH }
    $interopVersion = (& node --version).Trim()
    if ($LASTEXITCODE -ne 0 -or [version]$interopVersion.TrimStart('v') -lt [version]'24.21.0') {
        throw 'Independent clients require Node.js >=24.21.0.'
    }
    $env:NODE_TLS_REJECT_UNAUTHORIZED = $null
    New-Item -ItemType Directory -Path (Join-Path $interopTarget 'e2e') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $interopTarget 'security') -Force | Out-Null
    $aggregate = Join-Path $interopTarget 'e2e/oidc-interop.json'
    if (Test-Path -LiteralPath $aggregate) { Remove-Item -LiteralPath $aggregate }
    $python = Join-Path $interopRoot '.tmp/oidc-rp-python/Scripts/python.exe'
    if (!(Test-Path -LiteralPath $python -PathType Leaf)) {
        Invoke-InteropNative 'python' @('-m','venv',(Join-Path $interopRoot '.tmp/oidc-rp-python'))
    }
    $requirements = Join-Path $interopServer 'e2e/rp/requirements.lock'
    Invoke-InteropNative $python @('-m','pip','install','--disable-pip-version-check','--require-hashes','--only-binary=:all:','-r',$requirements)
    Invoke-InteropNative $python @('scripts/audit_python_dependencies.py',$requirements,'--output',(Join-Path $interopTarget 'security/oidc-rp-osv.json'))
    Invoke-InteropNative $python @('-m','unittest','discover','-s',(Join-Path $interopServer 'e2e/rp/tests'),'-v')
    Invoke-InteropNative '.\mvnw.cmd' @('-f',(Join-Path $interopServer 'pom.xml'),'-B','-ntp','test-compile','dependency:build-classpath','-Dmdep.includeScope=test',('-Dmdep.outputFile=' + (Join-Path $interopTarget 'oidc-lab-classpath.txt')))
    Push-Location (Join-Path $interopServer 'e2e')
    try {
        Invoke-InteropNative 'npm.cmd' @('ci','--no-audit','--no-fund')
        Invoke-InteropNative 'npx.cmd' @('--no-install','playwright','install','chromium')
    } finally { Pop-Location }
    foreach ($format in @('OPAQUE','JWT')) {
        $runName = 'oidc-interop-' + $format.ToLowerInvariant() + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
        $directory = Join-Path $interopRoot ('.tmp/' + $runName)
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try { $rpPort = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
        Invoke-InteropNative 'python' @('scripts/prepare_oidc_conformance.py','prepare','--output-directory',$directory,'--suite-base-url',('https://localhost:' + $rpPort),'--access-token-format',$format,'--interop')
        $env:NODE_EXTRA_CA_CERTS = Join-Path $directory 'server.crt'
        $reports.Add((Join-Path $directory 'interop-results.json'))
        Invoke-InteropNative 'node' @((Join-Path $interopServer 'e2e/interop/run.mjs'),$directory,$python)
    }
    Invoke-InteropNative 'python' (@('scripts/collect_oidc_interop.py') + $reports.ToArray() + @('--output',$aggregate))
} catch {
    $availableReports = @($reports | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    if ($availableReports.Count -gt 0) {
        try {
            & $python 'scripts/collect_oidc_interop.py' @availableReports '--output' $aggregate | Out-Null
        } catch { }
    }
    throw
} finally {
    $env:PATH = $interopOriginalPath
    $env:NODE_EXTRA_CA_CERTS = $interopOriginalCa
    $env:NODE_TLS_REJECT_UNAUTHORIZED = $interopOriginalTls
    Pop-Location
}
