<#
.SYNOPSIS
  Pruebas del IdP del perfil identidad (02-identidad T3-T4). Requiere el IdP levantado (`task up:identidad` en plataforma).
.DESCRIPTION
  (1) Discovery y JWKS desde el host por https://auth.<dominio> con TLS verificado.
  (2) semilla.js (datos sintéticos, T4) y humo.js: discovery, JWKS, configuración del realm, clientes y scopes, login PKCE.
  (2b) T4: claims.js (contrato de tokens, redirect_uri no registrada), mfa.js (H-IDN-09), seleccion.js (H-IDN-10),
       fgap.js (svc-organizacion sin escalada), orgctl.js (cliente sv-orgctl: device grant de platform-admin, 03 T9).
  (3) recuperacion.js: recuperación de contraseña de punta a punta con Mailpit (H-IDN-05) y política (IDN-NF6).
  (4) fuerza-bruta.js: bloqueo tras 5 fallos (H-IDN-06).
  (4b) T8: `task empresa:agregar` dos veces (idempotente), conflicto de ruc y empresa.js (organización, invitación, token del dueño).
  (5) Idempotencia: snapshot del realm, segunda importación (config-cli + paso FGAP), snapshot otra vez: iguales.
  (6) ratelimit.js: sv-ratelimit-login en Traefik (al final: deja la IP limitada unos segundos).
  Sale con código 1 si algo falla. Compatible con Windows PowerShell 5.1 y pwsh 7.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue' # PS 5.1: el stderr de docker/k6 no debe abortar
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$repo = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$plataforma = (Resolve-Path (Join-Path $repo '..\plataforma')).Path
$dominio = 'sisventas.localhost'
foreach ($l in Get-Content (Join-Path $plataforma '.env')) { if ($l -match '^\s*SV_DOMINIO=(.+)$') { $dominio = $Matches[1].Trim() } }
if ($env:SV_DOMINIO) { $dominio = $env:SV_DOMINIO }

$script:fallas = 0
function Write-Check([string]$Nombre, [bool]$Ok, [string]$Detalle = '') {
    if ($Ok) { Write-Host ("[OK]    {0} {1}" -f $Nombre, $Detalle) }
    else { Write-Host ("[FALLA] {0} {1}" -f $Nombre, $Detalle); $script:fallas++ }
}
# Corre `task identidad:<tarea>` en plataforma; devuelve las líneas (console.log de k6 en texto plano) y el código
function Invoke-Task([string[]]$a) {
    $out = & task -d $plataforma @a 2>&1 | ForEach-Object { "$_" } |
        Where-Object { $_ -notmatch 'orphan containers|^\s*Container |^task: \[' } |
        ForEach-Object { $_ -replace '^time="[^"]*" level=info msg="', '' -replace '" source=console$', '' -replace '\\"', '"' }
    [pscustomobject]@{ Lineas = @($out); Code = $LASTEXITCODE }
}
function Invoke-K6([string]$script) {
    Write-Host "== $script"
    $r = Invoke-Task @('identidad:k6', '--', $script)
    $r.Lineas | Where-Object { $_ -match '^\[(OK|FALLA)\]|level=(error|warning)' } | ForEach-Object { Write-Host $_ }
    Write-Check "$script (código de salida)" ($r.Code -eq 0) "($($r.Code))"
    $r
}
function Get-Snapshot {
    $r = Invoke-Task @('identidad:k6', '--', 'snapshot.js')
    ($r.Lineas | Select-String -Pattern 'SNAPSHOT \S+.*' | Select-Object -First 1 | ForEach-Object { $_.Matches[0].Value })
}

# ------------------------------------------------------------ 1. desde el host
Write-Host '== 1. Discovery y JWKS desde el host (TLS verificado)'
$curl = if ($IsLinux -or $IsMacOS) { 'curl' } else { 'curl.exe' }
[string[]]$tlsExtra = if ($IsLinux -or $IsMacOS) { @() } else { @('--ssl-no-revoke') }
$issuer = "https://auth.$dominio/realms/sisventas"
$d = & $curl @($tlsExtra + @('-sS', '--max-time', '10', "$issuer/.well-known/openid-configuration")) 2>&1
$okD = ($LASTEXITCODE -eq 0)
$disc = $null
if ($okD) { try { $disc = ($d -join '') | ConvertFrom-Json } catch { $okD = $false } }
Write-Check "$issuer/.well-known/openid-configuration" ($okD -and $disc.issuer -eq $issuer) $(if (-not $okD) { "($d)" } else { '' })
if ($okD) {
    $j = & $curl @($tlsExtra + @('-sS', '--max-time', '10', $disc.jwks_uri)) 2>&1
    $keys = $null
    try { $keys = (($j -join '') | ConvertFrom-Json).keys } catch { }
    Write-Check 'JWKS con clave RS256' ($null -ne ($keys | Where-Object { $_.alg -eq 'RS256' -and $_.use -eq 'sig' })) ''
}

# ------------------------------------------------------------ 2-4. pruebas k6
[void](Invoke-K6 'semilla.js')
[void](Invoke-K6 'humo.js')
[void](Invoke-K6 'claims.js')
[void](Invoke-K6 'mfa.js')
[void](Invoke-K6 'seleccion.js')
[void](Invoke-K6 'fgap.js')
[void](Invoke-K6 'orgctl.js')
[void](Invoke-K6 'recuperacion.js')
[void](Invoke-K6 'fuerza-bruta.js')

# ------------------------------------------------------------ 4b. task empresa:agregar (T8, RUNBOOK §2)
# Datos sintéticos = constantes de pruebas/empresa.js. Dos corridas (idempotencia), un conflicto y luego empresa.js
Write-Host '== 4b. task empresa:agregar (dos veces) y conflicto de ruc'
function Invoke-Empresa([string[]]$extra, [switch]$EsperaFalla) {
    $a = @('-d', $repo, 'empresa:agregar', 'NOMBRE=Empresa Runbook T8 S.A.C.', 'RUC=20999999990',
        'DUENO=dueno@empresa-t8.test', 'DUENO_NOMBRE=Dueño', 'DUENO_APELLIDO=Runbook') + $extra
    $out = & task @a 2>&1 | ForEach-Object { "$_" }
    $tid = ($out | Select-String -Pattern 'EMPRESA tenant_id=(\S+)' | Select-Object -First 1 | ForEach-Object { $_.Matches[0].Groups[1].Value })
    $out | Select-String -Pattern '\[(OK|FALLA)\][^"]*' | ForEach-Object { Write-Host "  $(if ($EsperaFalla) { $_.Matches[0].Value -replace '^\[FALLA\]', '(esperado)' } else { $_.Matches[0].Value })" }
    [pscustomobject]@{ Code = $LASTEXITCODE; Tenant = $tid; Texto = ($out -join "`n") }
}
$e1 = Invoke-Empresa @()
Write-Check 'empresa:agregar (1.ª) sin errores' ($e1.Code -eq 0 -and [bool]$e1.Tenant) "($($e1.Code)) $($e1.Tenant)"
$e2 = Invoke-Empresa @()
Write-Check 'empresa:agregar (2.ª) idempotente: mismo tenant_id' ($e2.Code -eq 0 -and $e2.Tenant -eq $e1.Tenant -and
    $e2.Texto -match 'organización ya existía') "$($e2.Tenant)"
$e3 = Invoke-Empresa @('ID=01938f00-0000-7000-8000-00000000e00a') -EsperaFalla
Write-Check 'empresa:agregar con ID de otra empresa → falla sin tocar nada' ($e3.Code -ne 0 -and
    $e3.Texto -match 'ya existe con otro ruc') "($($e3.Code))"
[void](Invoke-K6 'empresa.js')

# ------------------------------------------------------------ 5. idempotencia
Write-Host '== 5. Idempotencia de la importación'
$s1 = Get-Snapshot
$imp = Invoke-Task @('identidad:import')
$imp.Lineas | Select-String -Pattern 'ran in|ERROR|FGAP' | ForEach-Object { Write-Host "  $($_.Line.Trim())" }
Write-Check 'segunda importación sin errores' ($imp.Code -eq 0) "($($imp.Code))"
$s2 = Get-Snapshot
Write-Host "  antes:   $s1"
Write-Host "  después: $s2"
Write-Check 'segunda importación no produce cambios (snapshot igual)' ([bool]$s1 -and $s1 -eq $s2) ''

# ------------------------------------------------------------ 6. rate limit (al final)
[void](Invoke-K6 'ratelimit.js')

Write-Host ''
if ($script:fallas -gt 0) { Write-Host "RESULTADO: $($script:fallas) falla(s)"; exit 1 }
Write-Host 'RESULTADO: todo OK'
