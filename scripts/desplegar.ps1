# Despliega auth-server desde este PC: hace ssh al VPS y ejecuta el MISMO script que en el servidor
# (deploy/vps/desplegar-auth.sh). Pide confirmación antes de lanzarlo.
#
#   scripts/desplegar.ps1 [--sin-copia|--sin-traer|volver]
#
# DESPLEGAR_SSH: alias o host de ssh (por defecto infraestructura-ia).
# DESPLEGAR_REPO: ruta del clon en el servidor (por defecto auth-server, bajo el HOME).
param([Parameter(ValueFromRemainingArguments = $true)] [string[]] $Argumentos)
$ErrorActionPreference = 'Stop'
$destino = if ($env:DESPLEGAR_SSH) { $env:DESPLEGAR_SSH } else { 'infraestructura-ia' }
$repo = if ($env:DESPLEGAR_REPO) { $env:DESPLEGAR_REPO } else { 'auth-server' }
$permitidos = @('--sin-copia', '--sin-traer', 'volver')
foreach ($a in $Argumentos) {
  if ($permitidos -notcontains $a) { throw "Argumento desconocido: $a" }
}
$respuesta = Read-Host "Desplegar auth-server en $destino ($($Argumentos -join ' '))? [s/N]"
if ($respuesta -notin @('s', 'S')) { Write-Host 'Cancelado.'; exit 1 }
& ssh $destino "cd ~/$repo && deploy/vps/desplegar-auth.sh $($Argumentos -join ' ')"
exit $LASTEXITCODE
