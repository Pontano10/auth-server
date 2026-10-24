[CmdletBinding()]
param([string]$NodeDirectory)
$ErrorActionPreference = 'Stop'
$officialRoot = Split-Path -Parent $PSScriptRoot
$officialServer = Join-Path $officialRoot 'apps/auth-server'
$officialTarget = Join-Path $officialServer 'target'
$officialPath = $env:PATH
$officialMongoPort = $env:OIDC_OFFICIAL_MONGO_PORT
$officialContainer = 'auth-oidc-official-' + [guid]::NewGuid().ToString('N')
$officialImage = 'mongo@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070'
function Invoke-OfficialNative([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Official OIDC run failed; inspect its private reports.' }
}
Push-Location $officialRoot
try {
    if ($NodeDirectory) { $env:PATH = (Resolve-Path -LiteralPath $NodeDirectory).Path + ';' + $env:PATH }
    $source = Join-Path $officialRoot '.tmp/oidc-conformance-suite'
    if (!(Test-Path -LiteralPath $source -PathType Container)) {
        throw 'Prepare the pinned official suite checkout as described in docs/OIDC_CONFORMANCE.md.'
    }
    New-Item -ItemType Directory -Path (Join-Path $officialTarget 'e2e') -Force | Out-Null
    $aggregate = Join-Path $officialTarget 'e2e/oidc-official.json'
    if (Test-Path -LiteralPath $aggregate) { Remove-Item -LiteralPath $aggregate }
    Invoke-OfficialNative 'python' @('scripts/prepare_oidc_conformance.py','check','--source-directory',$source)
    $dirty = & git -C $source status --porcelain --untracked-files=no
    if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'The pinned official suite checkout must have unmodified tracked files.' }
    # Build the upstream tester using its documented build-only command. Product gates stay enabled.
    Invoke-OfficialNative '.\mvnw.cmd' @('-B','-ntp','-f',(Join-Path $source 'pom.xml'),'-Dmaven.test.skip=true','-Dpmd.skip=true','-Dcheckstyle.skip=true','package')
    Invoke-OfficialNative '.\mvnw.cmd' @('-f',(Join-Path $officialServer 'pom.xml'),'-B','-ntp','test-compile','dependency:build-classpath','-Dmdep.includeScope=test',('-Dmdep.outputFile=' + (Join-Path $officialTarget 'oidc-lab-classpath.txt')))
    if (!(Test-Path -LiteralPath (Join-Path $officialRoot 'node_modules/.package-lock.json'))) {
        Invoke-OfficialNative 'npm.cmd' @('ci','--no-audit','--no-fund')
    }
    Invoke-OfficialNative 'npm.cmd' @('exec','--workspace','@construk/auth-e2e','--','playwright','install','chromium')
    Invoke-OfficialNative 'docker' @('run','-d','--name',$officialContainer,'-p','127.0.0.1::27017',$officialImage)
    $mongoBinding = (& docker port $officialContainer '27017/tcp').Trim()
    if ($LASTEXITCODE -ne 0 -or $mongoBinding -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Invalid MongoDB loopback binding.' }
    $env:OIDC_OFFICIAL_MONGO_PORT = $Matches[1]
    $reports = [System.Collections.Generic.List[string]]::new()
    foreach ($format in @('OPAQUE','JWT')) {
        $directory = Join-Path $officialRoot ('.tmp/oidc-official-' + $format.ToLowerInvariant() + '-' + [guid]::NewGuid().ToString('N').Substring(0,8))
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try { $suitePort = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
        Invoke-OfficialNative 'python' @('scripts/prepare_oidc_conformance.py','prepare','--output-directory',$directory,'--suite-base-url',('https://localhost:' + $suitePort),'--access-token-format',$format)
        Invoke-OfficialNative 'node' @((Join-Path $officialServer 'e2e/conformance/run.mjs'),$directory)
        $reports.Add((Join-Path $directory 'official-results.json'))
    }
    Invoke-OfficialNative 'python' (@('scripts/collect_oidc_official.py') + $reports.ToArray() + @('--output',$aggregate))
} finally {
    & docker rm -f $officialContainer 2>$null | Out-Null
    $env:PATH = $officialPath
    $env:OIDC_OFFICIAL_MONGO_PORT = $officialMongoPort
    Pop-Location
}
