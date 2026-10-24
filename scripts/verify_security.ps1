[CmdletBinding()]
param(
    [switch]$PostgreSql,
    [switch]$Secrets,
    [switch]$Frontend,
    [switch]$Browser,
    [string]$NodeDirectory,
    [string]$PortalDirectory
)
$ErrorActionPreference = 'Stop'
$securityRoot = Split-Path -Parent $PSScriptRoot
$securityServer = Join-Path $securityRoot 'apps/auth-server'
$securityTarget = Join-Path $securityServer 'target'
$securityReportDirectory = Join-Path $securityTarget 'security'
$securityResults = [System.Collections.Generic.List[object]]::new()
$securityOriginalPath = $env:PATH
$securityOriginalPortalServer = $env:PORTAL_TEST_SERVER
$securityOriginalPortalFormat = $env:PORTAL_TEST_TOKEN_FORMAT
if (!$PortalDirectory) { $PortalDirectory = Join-Path $securityRoot 'apps/portal-admin' }
$securityFront = [System.IO.Path]::GetFullPath($PortalDirectory)
function Invoke-SecurityCheck([string]$Name, [string]$Executable, [string[]]$Arguments) {
    try {
        & $Executable @Arguments
        $checkCode = $LASTEXITCODE
    } catch {
        $checkCode = 2
        Write-Warning "$Name could not run: $($_.Exception.Message)"
    }
    $securityResults.Add([pscustomobject]@{ check = $Name; exit_code = $checkCode })
    if ($checkCode -ne 0) { Write-Warning "$Name did not pass ($checkCode). Continuing independent checks." }
}
Push-Location $securityRoot
try {
    New-Item -ItemType Directory -Path $securityReportDirectory -Force | Out-Null
    Invoke-SecurityCheck 'server-verify' '.\mvnw.cmd' @('-f',(Join-Path $securityServer 'pom.xml'),'-B','-ntp','-Psecurity-audit','clean','verify')
    Invoke-SecurityCheck 'evidence-collector-tests' 'python' @('-m','unittest','discover','-s','scripts/tests')
    # This validates preparation contracts, not execution of the official OIDC suite.
    Invoke-SecurityCheck 'oidc-profile-catalogue' 'python' @('scripts/prepare_oidc_conformance.py','check')
    Invoke-SecurityCheck 'server-sast' '.\mvnw.cmd' @('-f',(Join-Path $securityServer 'pom.xml'),'-B','-ntp','-Psecurity-audit','spotbugs:spotbugs')
    Invoke-SecurityCheck 'sast-gate' 'python' @('scripts/check_static_analysis.py',(Join-Path $securityTarget 'spotbugsXml.xml'))
    $serverTree = Join-Path $securityReportDirectory 'dependencies.txt'
    Invoke-SecurityCheck 'server-dependency-tree' '.\mvnw.cmd' @('-f',(Join-Path $securityServer 'pom.xml'),'-B','-ntp','dependency:tree',('-DoutputFile=' + $serverTree))
    Invoke-SecurityCheck 'server-osv' 'python' @('scripts/audit_dependencies.py',$serverTree,'--include-owned-public-group','es.construk.sendmail','--output',(Join-Path $securityReportDirectory 'osv.json'))
    Invoke-SecurityCheck 'npm-osv-workspaces' 'python' @('scripts/audit_npm_lock.py',(Join-Path $securityRoot 'package-lock.json'),'--output',(Join-Path $securityReportDirectory 'osv-npm-workspaces.json'))
    Invoke-SecurityCheck 'npm-osv-server-e2e' 'python' @('scripts/audit_npm_lock.py',(Join-Path $securityServer 'e2e/package-lock.json'),'--output',(Join-Path $securityReportDirectory 'osv-npm-server-e2e.json'))
    $securityLibrary = Join-Path $securityRoot 'libs/auth-rs-lib'
    Invoke-SecurityCheck 'library-verify' '.\mvnw.cmd' @('-B','-ntp','-f',(Join-Path $securityLibrary 'pom.xml'),'verify')
    Invoke-SecurityCheck 'library-dependency-tree' '.\mvnw.cmd' @('-B','-ntp','-f',(Join-Path $securityLibrary 'pom.xml'),'dependency:tree',('-DoutputFile=' + (Join-Path $securityLibrary 'target/security-dependencies.txt')))
    Invoke-SecurityCheck 'library-osv' 'python' @('scripts/audit_dependencies.py',(Join-Path $securityLibrary 'target/security-dependencies.txt'),'--output',(Join-Path $securityReportDirectory 'osv-library.json'))
    if ($PostgreSql) {
        try { & (Join-Path $PSScriptRoot 'verify_postgresql.ps1'); $securityResults.Add([pscustomobject]@{check='postgresql';exit_code=0}) }
        catch { $securityResults.Add([pscustomobject]@{check='postgresql';exit_code=1}); Write-Warning $_.Exception.Message }
    }
    if ($Browser) {
        try {
            & (Join-Path $PSScriptRoot 'verify_oidc_official.ps1') -NodeDirectory $NodeDirectory
            $securityResults.Add([pscustomobject]@{check='oidc-official';exit_code=0})
        } catch {
            $securityResults.Add([pscustomobject]@{check='oidc-official';exit_code=1})
            Write-Warning $_.Exception.Message
        }
        try {
            & (Join-Path $PSScriptRoot 'verify_oidc_interop.ps1') -NodeDirectory $NodeDirectory
            $securityResults.Add([pscustomobject]@{check='oidc-interop';exit_code=0})
        } catch {
            $securityResults.Add([pscustomobject]@{check='oidc-interop';exit_code=1})
            Write-Warning $_.Exception.Message
        }
        try {
            & (Join-Path $PSScriptRoot 'verify_browser.ps1') -NodeDirectory $NodeDirectory
            $securityResults.Add([pscustomobject]@{check='server-browser';exit_code=0})
        } catch {
            $securityResults.Add([pscustomobject]@{check='server-browser';exit_code=1})
            Write-Warning $_.Exception.Message
        }
    }
    if ($Browser) {
        try { & (Join-Path $PSScriptRoot 'verify_passkeys_browser.ps1') -NodeDirectory $NodeDirectory; $securityResults.Add([pscustomobject]@{check='passkeys-browser';exit_code=0}) }
        catch { $securityResults.Add([pscustomobject]@{check='passkeys-browser';exit_code=1}); Write-Warning $_.Exception.Message }
    }
    if ($Secrets) {
        foreach ($securityRepo in @($securityRoot, $securityLibrary, $securityFront)) {
            if (!(Test-Path -LiteralPath $securityRepo -PathType Container)) {
                $securityResults.Add([pscustomobject]@{check=('secrets-' + (Split-Path $securityRepo -Leaf));exit_code=2;error='Repository directory does not exist'})
                continue
            }
            $securityMount = $securityRepo.Replace('\','/') + ':/repo:ro'
            $securityConfig = (Join-Path $securityRoot '.gitleaks.toml').Replace('\','/') + ':/audit.toml:ro'
            $securityReportsMount = $securityReportDirectory.Replace('\','/') + ':/reports'
            $securitySecretReport = '/reports/secrets-' + (Split-Path $securityRepo -Leaf) + '.json'
            Invoke-SecurityCheck ('secrets-' + (Split-Path $securityRepo -Leaf)) 'docker' @('run','--rm','-v',$securityMount,'-v',$securityConfig,'-v',$securityReportsMount,'zricethezav/gitleaks:v8.30.1','dir','/repo','--config','/audit.toml','--redact=100','--no-banner','--report-format=json',('--report-path=' + $securitySecretReport))
        }
    }
    if ($Frontend) {
        if ($NodeDirectory) { $env:PATH = $NodeDirectory + ';' + $env:PATH }
        $securityNodeVersion = (& node -p 'process.versions.node').Trim()
        if ($LASTEXITCODE -ne 0 -or [version]$securityNodeVersion -lt [version]'24.21.0' -or [version]$securityNodeVersion -ge [version]'25.0.0') {
            throw 'Portal checks require Node >=24.21.0 <25; pass -NodeDirectory for the selected runtime.'
        }
        $securityNpmVersion = (& npm.cmd --version).Trim()
        if ($LASTEXITCODE -ne 0 -or [version]$securityNpmVersion -lt [version]'11.19.0' -or [version]$securityNpmVersion -ge [version]'12.0.0') {
            throw 'Portal checks require npm >=11.19.0 <12 in the selected Node directory.'
        }
        if (!(Test-Path -LiteralPath (Join-Path $securityFront 'angular.json') -PathType Leaf)) { throw 'PortalDirectory must identify the extracted portal-admin Angular project.' }
        Push-Location $securityFront
        try {
            $env:PORTAL_TEST_SERVER = $null
            $env:PORTAL_TEST_TOKEN_FORMAT = $null
            foreach ($securityScript in @('format:check','typecheck','lint','contract','test','build','e2e')) {
                Invoke-SecurityCheck ('portal-' + $securityScript) 'npm.cmd' @('run',$securityScript)
            }
            if ($Browser) {
                $env:PORTAL_TEST_SERVER = 'true'
                try {
                    foreach ($securityFormat in @('OPAQUE','JWT')) {
                        $env:PORTAL_TEST_TOKEN_FORMAT = $securityFormat
                        $securityFormatCheck = if ($securityFormat -eq 'JWT') { 'portal-e2e-server-jwt' } else { 'portal-e2e-server' }
                        Invoke-SecurityCheck $securityFormatCheck 'npm.cmd' @('run','e2e')
                    }
                } finally { $env:PORTAL_TEST_SERVER = $null; $env:PORTAL_TEST_TOKEN_FORMAT = $null }
            }
            Invoke-SecurityCheck 'frontend-runtime-advisories' 'npm.cmd' @('audit','--package-lock-only','--omit=dev','--audit-level=low','--registry=https://registry.npmjs.org')
            # The complete inventory is a separate gate: development tools can compromise builds.
            Invoke-SecurityCheck 'frontend-all-advisories' 'npm.cmd' @('audit','--package-lock-only','--audit-level=low','--registry=https://registry.npmjs.org')
        } finally { Pop-Location }
    }
} catch {
    $securityResults.Add([pscustomobject]@{check='runner';exit_code=2;error=$_.Exception.Message})
    Write-Warning $_.Exception.Message
} finally {
    $env:PATH = $securityOriginalPath
    $env:PORTAL_TEST_SERVER = $securityOriginalPortalServer
    $env:PORTAL_TEST_TOKEN_FORMAT = $securityOriginalPortalFormat
    $securityResults | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $securityReportDirectory 'checks.json') -Encoding utf8
    Pop-Location
}
if (@($securityResults | Where-Object { $_.exit_code -ne 0 }).Count) { exit 1 }
exit 0
