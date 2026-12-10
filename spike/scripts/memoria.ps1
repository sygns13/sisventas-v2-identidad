# (d) Muestrea memoria y CPU del contenedor de Keycloak con docker stats y resume (mín, media, máx).
# Uso: powershell -ExecutionPolicy Bypass -File scripts\memoria.ps1 -Etiqueta reposo -Segundos 60 [-Intervalo 5]
param(
    [Parameter(Mandatory = $true)][string]$Etiqueta,
    [int]$Segundos = 60,
    [int]$Intervalo = 5,
    [string]$Contenedor = 'sv-spike-kc-keycloak-1'
)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $PSScriptRoot '..\resultados'
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
$csv = Join-Path $dir "memoria-$Etiqueta.csv"

function ConvertTo-MiB([string]$v) {
    if ($v -match '^([\d\.]+)\s*([KMG]i?B|B)$') {
        $n = [double]$Matches[1]
        switch -Regex ($Matches[2]) { '^G' { return $n * 1024 } '^M' { return $n } '^K' { return $n / 1024 } default { return $n / 1MB } }
    }
    return [double]::NaN
}

$filas = @()
$fin = (Get-Date).AddSeconds($Segundos)
while ((Get-Date) -lt $fin) {
    $l = docker stats --no-stream --format '{{.MemUsage}};{{.CPUPerc}}' $Contenedor
    if (-not $l -or $l -notmatch ';') { Start-Sleep -Seconds $Intervalo; continue } # lectura transitoria vacía
    $p = $l -split ';'
    $mem = ConvertTo-MiB (($p[0] -split '/')[0].Trim())
    $cpu = [double]($p[1].TrimEnd('%'))
    $filas += [pscustomobject]@{ hora = (Get-Date -Format 'HH:mm:ss'); mem_mib = [math]::Round($mem, 1); cpu_pct = $cpu }
    Start-Sleep -Seconds $Intervalo
}
$filas | Export-Csv -NoTypeInformation -Path $csv
$m = $filas | Measure-Object mem_mib -Minimum -Maximum -Average
$c = $filas | Measure-Object cpu_pct -Maximum -Average
'{0}: muestras={1} mem MiB min={2:N0} media={3:N0} max={4:N0} | cpu % media={5:N1} max={6:N1}' -f `
    $Etiqueta, $m.Count, $m.Minimum, $m.Average, $m.Maximum, $c.Average, $c.Maximum
