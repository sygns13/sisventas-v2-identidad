# Spike 02-identidad T2 — capacidades de Keycloak

Entorno **desechable** para verificar las capacidades (a)–(e) de `02-identidad` T2 con Keycloak 26.8.2. No es el compose del perfil `identidad` (T3): datos sintéticos, HTTP sin TLS, puertos solo en `127.0.0.1`.

Resultados y conclusiones: [`RESULTADOS.md`](RESULTADOS.md). Salidas crudas: `resultados/`.

## Requisitos

Docker Desktop. Todo lo demás (Keycloak, PostgreSQL, keycloak-config-cli, k6) corre en contenedores con las versiones de `versions.env`.

## Uso (PowerShell, desde `spike/`)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\env.ps1          # .env con secretos aleatorios (ignorado por git)
powershell -ExecutionPolicy Bypass -File scripts\verificar.ps1    # desde cero: (c) importación x3, semilla de grupos, (a), (a2), (e), (b), FGAP por config-cli
powershell -ExecutionPolicy Bypass -File scripts\carga.ps1 -Escenario vps-1536 -Heap '-Xms256m -Xmx512m' -Cache local -Cpus 2 -Memoria 1536m   # (d)
docker compose --env-file versions.env --env-file .env --profile import --profile carga down -v               # limpiar
```

Consola: `http://localhost:18080` (usuario `admin`, contraseña en `.env`).

## Piezas

| Ruta | Qué es |
|---|---|
| `compose.yaml`, `versions.env` | Keycloak + PostgreSQL propios (proyecto `sv-spike-kc`); `config-cli` (perfil `import`) y `k6` (perfil `carga`) a demanda. Ejecutar siempre con `run --no-deps`: sin él, Compose recrea Keycloak si cambió una variable e invalida la medición |
| `realm/sisventas.yaml` | Realm como código (config-cli): organizaciones, clientes, scopes `sv-tenant`/`organization` (claim `tenant`), perfil de usuario, flujo `browser-sv` (paso Organization + MFA condicional), usuarios sintéticos |
| `realm-fgap/fgap.yaml` | Prueba aislada: permisos FGAP v2 por config-cli |
| `k6/lib.js` | Login por navegador (authorization code + PKCE S256) contra el formulario, TOTP (RFC 6238), JWT |
| `k6/a-claims.js` | (a) claims `tenant` (roles por empresa) y `roles`; O2 |
| `k6/a2-seleccion.js` | (a2) selección y cambio de empresa en el SPA tras el login (`prompt=none` + `organization:<alias>`) |
| `k6/a2-svc-grupos.js` | (a2) `svc-organizacion` gestiona grupos de organización (roles por empresa) |
| `k6/semilla-grupos.js` | Grupos de organización `rol-<rol>` y sus miembros (config-cli no los importa) |
| `k6/b-fgap.js` | (b) permisos finos de administración v2 para `svc-organizacion` (`MODO=grupo-org|usuario|todos`) |
| `k6/c-snapshot.js` | (c) hash del estado del realm para comparar importaciones |
| `k6/d-carga.js` | (d) 20 logins/s (`constant-arrival-rate`) |
| `k6/e-mfa.js` | (e) MFA TOTP: `platform-admin` por rol; empresa por atributo `mfa_requerido` |
| `scripts/*.ps1` | `env`, `verificar`, `carga`, `memoria` (muestreo con `docker stats`) |

Según `tasks.md` T2, el spike se elimina antes de T3 o queda como referencia.
