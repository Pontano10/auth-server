param([switch]$Install, [switch]$Browser, [switch]$AuthServer, [string]$AuthServerProject = '..\auth-server')
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$repositoryRoot = Split-Path -Parent (Split-Path -Parent $projectRoot)
Push-Location -LiteralPath $projectRoot
$previousTestServer = $env:PORTAL_TEST_SERVER
$previousServerProject = $env:AUTH_SERVER_PROJECT
try {
    $nodeVersion = (& node --version).Trim()
    $npmVersion = (& npm --version).Trim()
    if ($nodeVersion -ne 'v24.21.0' -or $npmVersion -ne '11.19.0') {
        throw 'Usa Node 24.21.0 y npm 11.19.0, definidos en .node-version y package.json.'
    }
    if ($Install) {
        Push-Location -LiteralPath $repositoryRoot
        try { & npm ci --ignore-scripts; if ($LASTEXITCODE) { throw 'npm ci falló' } }
        finally { Pop-Location }
    }
    foreach ($task in 'format:check', 'typecheck', 'lint', 'test', 'build', 'audit') {
        & npm run $task
        if ($LASTEXITCODE) { throw "Falló la comprobación: $task" }
    }
    if ($Browser -or $AuthServer) {
        $env:PORTAL_TEST_SERVER = 'false'
        & npm run e2e
        if ($LASTEXITCODE) { throw 'Fallaron las pruebas de navegador con el emisor simulado' }
    }
    if ($AuthServer) {
        $env:AUTH_SERVER_PROJECT = (Resolve-Path -LiteralPath $AuthServerProject).Path
        & npm run contract -- $env:AUTH_SERVER_PROJECT
        if ($LASTEXITCODE) { throw 'El contrato no coincide con auth-server' }
        $env:PORTAL_TEST_SERVER = 'true'
        & npm run e2e
        if ($LASTEXITCODE) { throw 'Fallaron las pruebas de navegador con auth-server' }
    }
} finally {
    $env:PORTAL_TEST_SERVER = $previousTestServer
    $env:AUTH_SERVER_PROJECT = $previousServerProject
    Pop-Location
}
