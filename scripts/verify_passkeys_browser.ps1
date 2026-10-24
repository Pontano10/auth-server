[CmdletBinding()]
param([string]$NodeDirectory)
$ErrorActionPreference='Stop'
$repoRoot=Split-Path -Parent $PSScriptRoot
$root=Join-Path $repoRoot 'apps/auth-server'
$savedPath=$env:PATH
$saved=@{}
foreach($n in @('AUTH_E2E_PORT','AUTH_E2E_PASSKEYS','AUTH_E2E_PASSKEY_KEYSTORE','AUTH_E2E_TOKEN_FORMAT')){$saved[$n]=[Environment]::GetEnvironmentVariable($n)}
function Invoke-PasskeyNative([string]$Executable,[string[]]$Arguments){& $Executable @Arguments;if($LASTEXITCODE -ne 0){throw "$Executable failed ($LASTEXITCODE)"}}
Push-Location $root
try {
 if($NodeDirectory){$env:PATH=(Resolve-Path -LiteralPath $NodeDirectory).Path+';'+$env:PATH}
 New-Item -ItemType Directory -Force -Path .tmp | Out-Null
 $env:AUTH_E2E_PASSKEY_KEYSTORE=Join-Path $root '.tmp/passkey-e2e.p12'
 if(!(Test-Path -LiteralPath $env:AUTH_E2E_PASSKEY_KEYSTORE)){
  Invoke-PasskeyNative (Join-Path $env:JAVA_HOME 'bin/keytool.exe') @('-genkeypair','-alias','passkey-e2e','-keyalg','RSA','-keysize','2048','-validity','3650','-dname','CN=localhost','-ext','SAN=dns:localhost','-storetype','PKCS12','-keystore',$env:AUTH_E2E_PASSKEY_KEYSTORE,'-storepass','fixture-only','-keypass','fixture-only','-noprompt')
 }
 Invoke-PasskeyNative (Join-Path $repoRoot 'mvnw.cmd') @('-f',(Join-Path $root 'pom.xml'),'-B','-ntp','test-compile','dependency:build-classpath','-Dmdep.includeScope=test',('-Dmdep.outputFile=' + (Join-Path $root 'target/e2e-classpath.txt')))
 $env:AUTH_E2E_PASSKEYS='true'
 Push-Location (Join-Path $root 'e2e')
 try{
  Invoke-PasskeyNative 'npm.cmd' @('ci','--no-audit','--no-fund')
  Invoke-PasskeyNative 'npx.cmd' @('--no-install','playwright','install','chromium')
  foreach($format in @('OPAQUE','JWT')){
   $env:AUTH_E2E_TOKEN_FORMAT=$format
   $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start();try{$env:AUTH_E2E_PORT=[string]$listener.LocalEndpoint.Port}finally{$listener.Stop()}
   Invoke-PasskeyNative 'npm.cmd' @('test')
  }
 }finally{Pop-Location}
}finally{
 foreach($n in $saved.Keys){[Environment]::SetEnvironmentVariable($n,$saved[$n])}
 $env:PATH=$savedPath;Pop-Location
}
