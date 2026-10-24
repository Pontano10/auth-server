[CmdletBinding()]
param([switch]$PostgreSql, [switch]$Browser, [string]$NodeDirectory, [switch]$Dependencies, [switch]$Secrets, [switch]$Library)
$ErrorActionPreference = 'Stop'
$auditRoot = Split-Path -Parent $PSScriptRoot
$serverRoot = Join-Path $auditRoot 'apps/auth-server'
$serverTarget = Join-Path $serverRoot 'target'
$libraryPath = Join-Path $auditRoot 'libs/auth-rs-lib'
function Invoke-AuditNative([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE" }
}
Push-Location $auditRoot
try {
    Invoke-AuditNative '.\mvnw.cmd' @('-f',(Join-Path $serverRoot 'pom.xml'),'-B','-ntp','-Psecurity-audit','clean','verify','spotbugs:spotbugs')
    Invoke-AuditNative 'python' @('scripts/check_static_analysis.py',(Join-Path $serverTarget 'spotbugsXml.xml'))
    if ($Dependencies) {
        $serverTree = Join-Path $serverTarget 'audit-dependency-tree.txt'
        Invoke-AuditNative '.\mvnw.cmd' @('-f',(Join-Path $serverRoot 'pom.xml'),'-B','-ntp','dependency:tree',("-DoutputFile=$serverTree"))
        Invoke-AuditNative 'python' @('scripts/audit_dependencies.py',$serverTree,'--include-owned-public-group','es.construk.sendmail','--output',(Join-Path $serverTarget 'osv-report.json'))
        Invoke-AuditNative 'python' @('scripts/audit_npm_lock.py',(Join-Path $auditRoot 'package-lock.json'),'--output',(Join-Path $serverTarget 'osv-npm-workspaces.json'))
        Invoke-AuditNative 'python' @('scripts/audit_npm_lock.py',(Join-Path $serverRoot 'e2e/package-lock.json'),'--output',(Join-Path $serverTarget 'osv-npm-server-e2e.json'))
    }
    if ($Secrets) {
        $mount = $auditRoot.Replace('\','/') + ':/repo'
        Invoke-AuditNative 'docker' @('run','--rm','-v',$mount,'zricethezav/gitleaks:v8.30.1','dir','/repo','--config','/repo/.gitleaks.toml','--redact=100','--no-banner','--report-format','json','--report-path','/repo/apps/auth-server/target/gitleaks-current.json')
    }
    if ($PostgreSql) { & (Join-Path $PSScriptRoot 'verify_postgresql.ps1') }
    if ($Browser) { & (Join-Path $PSScriptRoot 'verify_browser.ps1') -NodeDirectory $NodeDirectory }
    if ($Library) {
        if (!(Test-Path (Join-Path $libraryPath 'pom.xml'))) { throw "Missing library project: $libraryPath" }
        Invoke-AuditNative '.\mvnw.cmd' @('-B','-ntp','-f',(Join-Path $libraryPath 'pom.xml'),'verify')
        if ($Dependencies) {
            $libraryTree = Join-Path $libraryPath 'target/audit-dependency-tree.txt'
            Invoke-AuditNative '.\mvnw.cmd' @('-B','-ntp','-f',(Join-Path $libraryPath 'pom.xml'),'dependency:tree',"-DoutputFile=$libraryTree")
            Invoke-AuditNative 'python' @('scripts/audit_dependencies.py',$libraryTree,'--output',(Join-Path $libraryPath 'target/osv-report.json'))
        }
        if ($Secrets) {
            $libraryMount = $libraryPath.Replace('\','/') + ':/repo'
            $configMount = (Join-Path $auditRoot '.gitleaks.toml').Replace('\','/') + ':/audit-config.toml:ro'
            Invoke-AuditNative 'docker' @('run','--rm','-v',$libraryMount,'-v',$configMount,'zricethezav/gitleaks:v8.30.1','dir','/repo','--config','/audit-config.toml','--redact=100','--no-banner','--report-format','json','--report-path','/repo/target/gitleaks-current.json')
        }
    }
} finally { Pop-Location }
