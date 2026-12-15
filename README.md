# sisventas-v2 — identidad

Proveedor de identidad de la v2 (Keycloak, ADR-002): realm `sisventas` como código, compose del perfil `identidad` y servicio `authz` (destino del ForwardAuth de Traefik).

- Spec: `.specs/02-identidad/` (workspace `SistemaVentas2020`).
- Estructura de repos: ADR-018.
- Licencia: propietaria, todos los derechos reservados (ver `LICENSE`).

## Uso local

Requiere `../plataforma` con `task setup` hecho. `task up` levanta el IdP (`https://auth.sisventas.localhost`) y Mailpit (`https://mail.sisventas.localhost`), aplica `realm/` y levanta `authz`; `task test` corre las pruebas del IdP y `task test:borde` las del borde (ForwardAuth, requiere `../ping`). Alta de empresa sin superadmin: `task empresa:agregar`.

Arranque desde cero (clon limpio) y operación (empresas, rotación de claves, reset del admin, auditoría, SMTP, equivalencias con Zitadel): [`RUNBOOK.md`](RUNBOOK.md). Convenciones para Claude Code: `CLAUDE.md`.
