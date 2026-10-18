[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$auditRoot = Split-Path -Parent $PSScriptRoot
$auditContainer = 'auth-audit-' + [Guid]::NewGuid().ToString('N')
$auditPassword = [Guid]::NewGuid().ToString('N')
# MariaDB 11.8 image used in the 2026-10-07 audit; update deliberately after testing.
$auditImage = 'mariadb@sha256:6422478cb8e159f080fb1d8ccf65101e26fe51385787fde7d16c3b165a331f15'
function Invoke-AuditNative([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE" }
}
Push-Location $auditRoot
try {
    Invoke-AuditNative 'docker' @('run','-d','--name',$auditContainer,'-e',"MARIADB_ROOT_PASSWORD=$auditPassword",'-e','MARIADB_DATABASE=auth','-p','127.0.0.1::3306',$auditImage)
    $ready = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        # mysqladmin ping can return 0 on "Access denied" during initialization; execute a real query.
        & docker exec $auditContainer mariadb -uroot "-p$auditPassword" --batch -e 'SELECT 1' 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (!$ready) { throw 'The isolated MariaDB did not become ready' }
    Invoke-AuditNative 'docker' @('cp','db/schema.sql',"${auditContainer}:/tmp/schema.sql")
    Invoke-AuditNative 'docker' @('exec',$auditContainer,'sh','-c',"mariadb -uroot -p$auditPassword auth < /tmp/schema.sql")
    $auditPort = (& docker port $auditContainer '3306/tcp').Trim()
    if ($auditPort -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Unexpected database port binding' }
    $auditJdbc = 'jdbc:mariadb://' + $auditPort + '/auth'
    # Preserve the coverage and reports from clean verify; this is an additional database run.
    # The project has no production data: validate the final schema directly, without migrations.
    Invoke-AuditNative (Join-Path $auditRoot 'mvnw.cmd') @('-B','-ntp','-Dtest=SecurityFlowTest,AdminApiIntegrationTest,OidcComplianceTest,OidcRobustnessTest,SessionLifecycleTest,PersistentSessionModelTest,ProtocolPolicyTest,RevocationBarrierTest,SessionManagementApiTest,AuthorizationCodeReplayTest,BackchannelLogoutTest,IdentityNotificationTest,EmailVerificationTest,PasswordRecoveryTest,FactorRecoveryTest,PasskeyFlowTest','-Djacoco.skip=true','-Dtest.reports.directory=target/mariadb-reports',"-Daudit.jdbc.url=$auditJdbc",'-Daudit.jdbc.driver=org.mariadb.jdbc.Driver','-Daudit.jdbc.username=root',"-Daudit.jdbc.password=$auditPassword",'-Daudit.jdbc.ddl=validate','test')
} finally {
    # Remove only the exact, randomly named container created for this invocation.
    & docker rm -f $auditContainer 2>$null | Out-Null
    Pop-Location
}
