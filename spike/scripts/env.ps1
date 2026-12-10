# Genera spike/.env con secretos aleatorios (ignorado por git). No sobrescribe si ya existe.
# Uso: powershell -File scripts\env.ps1 [-Forzar]
param([switch]$Forzar)
$ErrorActionPreference = 'Stop'
$ruta = Join-Path $PSScriptRoot '..\.env'
if ((Test-Path $ruta) -and -not $Forzar) { Write-Host ".env ya existe (usa -Forzar)"; exit 0 }

function New-Secreto([int]$n = 24) {
    $bytes = New-Object byte[] $n
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    # Base64 url-safe sin relleno; prefijo para cumplir políticas de contraseña (mayúscula, dígito, símbolo)
    'Sv9!' + ([Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_'))
}

$lineas = @(
    "SPIKE_PG_PASSWORD=$(New-Secreto)"
    "SPIKE_KC_ADMIN_PASSWORD=$(New-Secreto)"
    "SPIKE_USER_PASSWORD=$(New-Secreto)"
    "SPIKE_SVC_SECRET=$(New-Secreto 32)"
    "SPIKE_KC_HEAP="
)
[IO.File]::WriteAllLines((Resolve-Path (Split-Path $ruta)).Path + '\.env', $lineas)
Write-Host ".env generado"
