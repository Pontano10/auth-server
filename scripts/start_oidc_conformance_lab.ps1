[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$LabDirectory
)
$ErrorActionPreference = 'Stop'
$conformanceRoot = Split-Path -Parent $PSScriptRoot
$conformanceServer = Join-Path $conformanceRoot 'apps/auth-server'
$conformanceTarget = Join-Path $conformanceServer 'target'
Push-Location $conformanceRoot
try {
    $labPath = [System.IO.Path]::GetFullPath($LabDirectory)
    $privateRoot = [System.IO.Path]::GetFullPath((Join-Path $conformanceRoot '.tmp')) + [System.IO.Path]::DirectorySeparatorChar
    if (!$labPath.StartsWith($privateRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'The lab must be prepared in this checkout under .tmp/.'
    }
    if (!(Test-Path -LiteralPath (Join-Path $labPath 'lab.private.json') -PathType Leaf)) {
        throw 'Prepare the lab with scripts/prepare_oidc_conformance.py first.'
    }
    & .\mvnw.cmd -f (Join-Path $conformanceServer 'pom.xml') -B -ntp test-compile dependency:build-classpath '-Dmdep.includeScope=test' ('-Dmdep.outputFile=' + (Join-Path $conformanceTarget 'oidc-lab-classpath.txt'))
    if ($LASTEXITCODE -ne 0) { throw 'Conformance lab compilation failed.' }
    $dependencyClasspath = (Get-Content -LiteralPath (Join-Path $conformanceTarget 'oidc-lab-classpath.txt') -Raw).Trim()
    $separator = [System.IO.Path]::PathSeparator
    $classpath = (Join-Path $conformanceTarget 'test-classes') + $separator + (Join-Path $conformanceTarget 'classes') + $separator + $dependencyClasspath
    $mockitoAgent = $dependencyClasspath.Split($separator) | Where-Object { (Split-Path $_ -Leaf) -match '^mockito-core-.*\.jar$' } | Select-Object -First 1
    if (!$mockitoAgent) { throw 'Mockito agent is missing from the test classpath.' }
    & java ('-javaagent:' + $mockitoAgent) '-Xshare:off' -cp $classpath es.construk.authserver.ConformanceLabServer (Join-Path $labPath 'lab.private.json')
    if ($LASTEXITCODE -ne 0) { throw 'Conformance lab failed.' }
} finally { Pop-Location }
