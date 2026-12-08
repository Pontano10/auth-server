[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$auditRoot = Split-Path -Parent $PSScriptRoot
$serverRoot = Join-Path $auditRoot 'apps/auth-server'
$auditContainer = 'auth-audit-' + [Guid]::NewGuid().ToString('N')
$auditPassword = [Guid]::NewGuid().ToString('N')
# PostgreSQL 18.6, the version deployed next to ConsBonela Gestión; update deliberately after testing.
$auditImage = 'postgres:18.6@sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336'
function Invoke-AuditNative([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE" }
}
Push-Location $auditRoot
try {
    Invoke-AuditNative 'docker' @('run','-d','--name',$auditContainer,'-e',"POSTGRES_PASSWORD=$auditPassword",'-p','127.0.0.1::5432',$auditImage)
    $ready = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        # pg_isready answers before the init scripts finish; execute a real TCP query with auth.
        # A refused connection is expected while PostgreSQL initializes. Keep native stderr from
        # becoming a terminating PowerShell error so the readiness loop can retry it.
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & docker exec -e "PGPASSWORD=$auditPassword" $auditContainer psql -h 127.0.0.1 -U postgres -Atc 'SELECT 1' 2>$null | Out-Null
            $probeExitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($probeExitCode -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (!$ready) { throw 'The isolated PostgreSQL did not become ready' }
    # Same layout as the deployment: the application account owns its database but is not superuser.
    Invoke-AuditNative 'docker' @('exec',$auditContainer,'psql','-U','postgres','-v','ON_ERROR_STOP=1','-q','-c',"CREATE ROLE authserver LOGIN PASSWORD '$auditPassword'",'-c','CREATE DATABASE auth OWNER authserver')
    Invoke-AuditNative 'docker' @('cp',(Join-Path $serverRoot 'db/schema.sql'),"${auditContainer}:/tmp/schema.sql")
    Invoke-AuditNative 'docker' @('exec','-e',"PGPASSWORD=$auditPassword",$auditContainer,'psql','-h','localhost','-U','authserver','-d','auth','-v','ON_ERROR_STOP=1','-q','-f','/tmp/schema.sql')
    $auditPort = (& docker port $auditContainer '5432/tcp').Trim()
    if ($auditPort -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Unexpected database port binding' }
    $auditJdbc = 'jdbc:postgresql://' + $auditPort + '/auth'
    # Preserve the coverage and reports from clean verify; this is an additional database run.
    # The project has no production data: validate the final schema directly, without migrations.
    $previousPairwiseSecret = $env:OIDC_PAIRWISE_SUBJECT_SECRET
    $env:OIDC_PAIRWISE_SUBJECT_SECRET = [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')
    try {
        Invoke-AuditNative (Join-Path $auditRoot 'mvnw.cmd') @('-f',(Join-Path $serverRoot 'pom.xml'),'-B','-ntp','-Dtest=SecurityFlowTest,AdminApiIntegrationTest,OidcComplianceTest,OidcRobustnessTest,SessionLifecycleTest,PersistentSessionModelTest,ProtocolPolicyTest,RevocationBarrierTest,SessionManagementApiTest,AuthorizationCodeReplayTest,BackchannelLogoutTest,IdentityNotificationTest,EmailVerificationTest,PasswordRecoveryTest,FactorRecoveryTest,PasskeyFlowTest,SharedStateJdbcTest,ClientCredentialsFlowTest,ClientAssertionReplayIntegrationTest,ErasureTrailTest','-Djacoco.skip=true',('-Dtest.reports.directory=' + (Join-Path $serverRoot 'target/postgresql-reports')),"-Daudit.jdbc.url=$auditJdbc",'-Daudit.jdbc.driver=org.postgresql.Driver','-Daudit.jdbc.username=authserver',"-Daudit.jdbc.password=$auditPassword",'-Daudit.jdbc.ddl=validate','test')
    } finally {
        $env:OIDC_PAIRWISE_SUBJECT_SECRET = $previousPairwiseSecret
    }
} finally {
    # Remove only the exact, randomly named container created for this invocation.
    & docker rm -f $auditContainer 2>$null | Out-Null
    Pop-Location
}
