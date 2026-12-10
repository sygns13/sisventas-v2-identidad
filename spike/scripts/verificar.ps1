# Spike 02-identidad T2: corre desde cero las verificaciones (a), (a2), (b), (c) y (e) y guarda la salida en resultados/.
# Requiere Docker. Uso: powershell -ExecutionPolicy Bypass -File scripts\verificar.ps1 [-SinReset]
param([switch]$SinReset)
$ErrorActionPreference = 'Continue' # PS 5.1: el stderr de docker con 2>&1 no debe abortar
[Console]::OutputEncoding = [Text.Encoding]::UTF8 # la salida de docker/k6 es UTF-8
$spike = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $spike
$res = Join-Path $spike 'resultados'
if (-not (Test-Path $res)) { New-Item -ItemType Directory -Path $res | Out-Null }
if (-not (Test-Path '.env')) { & (Join-Path $PSScriptRoot 'env.ps1') }

# Perfil de un solo nodo (ver RESULTADOS.md (d)): heap acotado y caché local
$env:SPIKE_KC_HEAP = '-Xms256m -Xmx512m'
$env:SPIKE_KC_CACHE = 'local'
$dc = @('compose', '--env-file', 'versions.env', '--env-file', '.env')

function Invoke-Dc([string[]]$a) { & docker @($dc + $a) 2>&1 | Where-Object { $_ -notmatch '^\s*Container ' } }
function Invoke-K6([string]$script, [string[]]$extra = @()) {
    Invoke-Dc (@('run', '--rm', '--no-deps') + $extra + @('k6', 'run', '--quiet', "/scripts/$script"))
}
function Save-Out([string]$nombre, $lineas) {
    $f = Join-Path $res $nombre
    # Convierte los console.log de k6 (msg="...") en texto legible
    $lineas | ForEach-Object { "$_" -replace '^time="[^"]*" level=info msg="', '' -replace '" source=console$', '' -replace '\\n', "`n" -replace '\\"', '"' } |
        Set-Content -Encoding utf8 $f
    Write-Host "  -> resultados\$nombre"
}

if (-not $SinReset) {
    Write-Host '== Reinicio desde cero (down -v)'
    Invoke-Dc @('--profile', 'import', '--profile', 'carga', 'down', '-v') | Out-Null
}
Write-Host '== Arranque'
Invoke-Dc @('up', '-d', '--wait', 'keycloak') | Out-Null

Write-Host '== (c) Importación x3 + snapshot tras cada una'
$c = @()
foreach ($i in 1..3) {
    $c += "import$i " + ((Invoke-Dc @('run', '--rm', '--no-deps', 'config-cli') | Select-String 'ran in|ERROR') -join ' ')
    $c += "snap$i " + ((Invoke-K6 'c-snapshot.js' | Select-String 'SNAPSHOT') -replace '.*(SNAPSHOT[^"]*).*', '$1')
}
Save-Out 'c-idempotencia.txt' $c

Write-Host '== Semilla: grupos de organización con roles de empresa (a2; config-cli no los importa)'
Save-Out 'semilla-grupos.txt' (Invoke-K6 'semilla-grupos.js')

Write-Host '== (a) claims tenant / roles'
Save-Out 'a-claims.txt' (Invoke-K6 'a-claims.js')

Write-Host '== (a2) selección de empresa en el SPA tras el login'
Save-Out 'a2-seleccion.txt' (Invoke-K6 'a2-seleccion.js')

Write-Host '== (e) MFA condicional'
Save-Out 'e-mfa.txt' (Invoke-K6 'e-mfa.js')

Write-Host '== (b) FGAP v2 (grupo-org, usuario, todos)'
$grupo = (& docker @($dc + @('exec', '-T', 'postgres', 'psql', '-U', 'keycloak', '-d', 'keycloak', '-tAc',
    "select group_id from org where alias='01938f00-0000-7000-8000-00000000e00a'"))).Trim()
foreach ($m in 'grupo-org', 'usuario', 'todos') {
    Save-Out "b-fgap-$m.txt" (Invoke-K6 'b-fgap.js' @('-e', "MODO=$m", '-e', "GRUPO_ORG_A=$grupo"))
}

Write-Host '== (a2) svc-organizacion gestiona grupos de organización (con los permisos del modo todos)'
Save-Out 'a2-svc-grupos.txt' (Invoke-K6 'a2-svc-grupos.js')

Write-Host '== (c) FGAP v2 por config-cli'
$fg = Invoke-Dc @('run', '--rm', '--no-deps', '-v', "$spike\realm-fgap:/config:ro", 'config-cli') | Select-String 'ran in|ERROR' | Select-Object -First 2
# Hallazgo: con estado remoto (valor por defecto), importar un archivo parcial BORRA los clientes que gestionaba la importación anterior.
$cl = Invoke-K6 'c-snapshot.js' @('-e', 'CLIENTES=1') | Select-String 'CLIENTES' | ForEach-Object { $_ -replace '.*(CLIENTES[^"]*).*', '$1' }
$fg += "tras importar realm-fgap: $cl"
$fg += "reimportar realm/: " + ((Invoke-Dc @('run', '--rm', '--no-deps', 'config-cli') | Select-String 'ran in|ERROR') -join ' ')
$cl = Invoke-K6 'c-snapshot.js' @('-e', 'CLIENTES=1') | Select-String 'CLIENTES' | ForEach-Object { $_ -replace '.*(CLIENTES[^"]*).*', '$1' }
$fg += "tras reimportar realm/: $cl"
# Hallazgo a2: al recrearse sisventas-api sus roles cambian de id y los grupos de organización pierden sus roles → volver a sembrar
$fg += "semilla tras reimportar: " + ((Invoke-K6 'semilla-grupos.js' | Select-String 'SEMILLA') -replace '.*(SEMILLA[^"]*).*', '$1')
Save-Out 'c-fgap-config-cli.txt' $fg
Write-Host 'Listo.'
