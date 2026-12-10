# Spike 02-identidad T2 (d): memoria en reposo y con 20 logins/s para un escenario de configuración.
# Recrea Keycloak con el escenario, espera, mide reposo, corre k6 midiendo en paralelo, y repite la carga en caliente.
# Uso: powershell -ExecutionPolicy Bypass -File scripts\carga.ps1 -Escenario vps -Heap '-Xms256m -Xmx512m' -Cache local -Cpus 2 -Memoria 1536m
param(
    [Parameter(Mandatory = $true)][string]$Escenario,
    [string]$Heap = '',          # vacío = valores por defecto de la imagen (% de la RAM visible)
    [string]$Cache = 'ispn',     # ispn | local
    [string]$Cpus = '',          # p. ej. 2 (docker update); vacío = sin límite
    [string]$Memoria = '',       # p. ej. 1536m (docker update); vacío = sin límite
    [string]$Duracion = '2m'
)
$ErrorActionPreference = 'Continue' # PS 5.1: el stderr de docker con 2>&1 no debe abortar
[Console]::OutputEncoding = [Text.Encoding]::UTF8 # la salida de docker/k6 es UTF-8
$spike = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $spike
$env:SPIKE_KC_HEAP = $Heap
$env:SPIKE_KC_CACHE = $Cache
$dc = @('compose', '--env-file', 'versions.env', '--env-file', '.env')
$mem = Join-Path $PSScriptRoot 'memoria.ps1'
$res = Join-Path $spike 'resultados'

& docker @($dc + @('up', '-d', '--force-recreate', '--wait', 'keycloak')) 2>&1 | Out-Null
if ($Cpus -or $Memoria) {
    $u = @('update')
    if ($Cpus) { $u += @('--cpus', $Cpus) }
    if ($Memoria) { $u += @('--memory', $Memoria, '--memory-swap', $Memoria) }
    & docker @($u + @('sv-spike-kc-keycloak-1')) | Out-Null
}
Start-Sleep -Seconds 60
& $mem -Etiqueta "reposo-$Escenario" -Segundos 60

foreach ($fase in 'frio', 'caliente') {
    $seg = 125
    $job = Start-Job -ScriptBlock { param($m, $e, $s) & powershell -NoProfile -ExecutionPolicy Bypass -File $m -Etiqueta $e -Segundos $s } `
        -ArgumentList $mem, "carga20-$Escenario-$fase", $seg
    $out = & docker @($dc + @('run', '--rm', '--no-deps', '-e', "DURACION=$Duracion", 'k6', 'run', '/scripts/d-carga.js')) 2>&1
    $out | Set-Content -Encoding utf8 (Join-Path $res "d-carga20-$Escenario-$fase.txt")
    Receive-Job -Wait $job
    $fallas = $out | Select-String 'FALLA' | ForEach-Object { ($_ -replace '.*(FALLA[^"]*).*', '$1') } | Group-Object | ForEach-Object { "$($_.Count) $($_.Name)" }
    if ($fallas) { $fallas }
    $out | Select-String 'login → token|↳|paso:password \}|dropped_iterations\.\.' | ForEach-Object { $_.Line.Trim() }
}
& $mem -Etiqueta "postcarga-$Escenario" -Segundos 20
docker inspect sv-spike-kc-keycloak-1 --format 'OOMKilled={{.State.OOMKilled}} Estado={{.State.Status}}'
