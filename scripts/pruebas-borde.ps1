<#
.SYNOPSIS
  Pruebas del borde (02-identidad T6): authz + ForwardAuth en Traefik y autenticación en ping.
.DESCRIPTION
  Requiere la identidad levantada (`task up` en identidad = `task up:identidad` en plataforma) y el repo ../ping.
  (0) borde:verificar (plataforma): toda ruta /api y /graphql con sv-ratelimit y luego sv-forwardauth (R143, R144).
  (1) Levanta o actualiza authz (identidad:authz), ping (servicio:up SVC=ping) y el eco de cabeceras (identidad:eco:up).
  (2) semilla.js (usuarios sintéticos de T4).
  (3) borde.js: 401 en el borde sin token o con token falso, cabeceras X-* en el servicio, /graphql y /graphql/ws,
      ping directo (sin Traefik) con token falso → 401, RLS y 403 por Traefik.
  (4) verify-carga.js: carga corta sobre /verify (p99 < 5 ms, IDN-NF4) con dos rotaciones de la clave del IdP sin
      errores: planificada (pasiva → activa) y de emergencia (kid desconocido) (R145).
  (5) Retira el eco. Sale con código 1 si algo falla. Compatible con Windows PowerShell 5.1 y pwsh 7.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue' # PS 5.1: el stderr de docker/k6 no debe abortar
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$repo = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$plataforma = (Resolve-Path (Join-Path $repo '..\plataforma')).Path

$script:fallas = 0
function Write-Check([string]$Nombre, [bool]$Ok, [string]$Detalle = '') {
    if ($Ok) { Write-Host ("[OK]    {0} {1}" -f $Nombre, $Detalle) }
    else { Write-Host ("[FALLA] {0} {1}" -f $Nombre, $Detalle); $script:fallas++ }
}
function Invoke-Task([string[]]$a) {
    $out = & task -d $plataforma @a 2>&1 | ForEach-Object { "$_" } |
        Where-Object { $_ -notmatch 'orphan containers|^\s*Container |^task: \[' } |
        ForEach-Object { $_ -replace '^time="[^"]*" level=info msg="', '' -replace '" source=console$', '' -replace '\\"', '"' }
    [pscustomobject]@{ Lineas = @($out); Code = $LASTEXITCODE }
}
function Invoke-Paso([string]$Nombre, [string[]]$a) {
    Write-Host "== $Nombre"
    $r = Invoke-Task $a
    if ($r.Code -ne 0) { $r.Lineas | Select-Object -Last 20 | ForEach-Object { Write-Host "  $_" } }
    Write-Check $Nombre ($r.Code -eq 0) "($($r.Code))"
    $r.Code -eq 0
}
function Invoke-K6([string]$script, [string[]]$vars = @()) {
    Write-Host "== $script"
    $r = Invoke-Task (@('identidad:k6') + $vars + @('--', $script))
    $r.Lineas | Where-Object { $_ -match '^\[(OK|FALLA)\]|level=(error|warning)|^(setup|rotación|teardown):' } | ForEach-Object { Write-Host $_ }
    Write-Check "$script (código de salida)" ($r.Code -eq 0) "($($r.Code))"
}

$listo = (Invoke-Paso 'rutas de API con sv-ratelimit + sv-forwardauth (borde:verificar)' @('borde:verificar')) -and
    (Invoke-Paso 'authz levantado (JWKS cargado)' @('identidad:authz')) -and
    (Invoke-Paso 'ping levantado (auth con libs-go)' @('servicio:up', 'SVC=ping')) -and
    (Invoke-Paso 'eco de cabeceras levantado' @('identidad:eco:up'))
try {
    if ($listo) {
        Invoke-K6 'semilla.js'
        Invoke-K6 'borde.js'
        Invoke-K6 'verify-carga.js' @('K6_SUMMARY=compact')
    }
}
finally {
    [void](Invoke-Task @('identidad:eco:down'))
}

Write-Host ''
if ($script:fallas -gt 0) { Write-Host "RESULTADO: $($script:fallas) falla(s)"; exit 1 }
Write-Host 'RESULTADO: todo OK'
