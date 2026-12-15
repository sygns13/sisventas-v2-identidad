# sisventas-v2 — identidad

Proveedor de identidad de la v2 (Keycloak, ADR-002): realm `sisventas` como código, compose del perfil `identidad` y servicio `authz` (destino del ForwardAuth de Traefik).

- Spec: `.specs/02-identidad/` (workspace `SistemaVentas2020`).
- Estructura de repos: ADR-018.
- Licencia: propietaria, todos los derechos reservados (ver `LICENSE`).

## Uso local

Requiere `../plataforma` con `task setup` hecho. `task up` levanta el IdP (`https://auth.sisventas.localhost`) y Mailpit (`https://mail.sisventas.localhost`) y aplica `realm/`; `task test` corre las pruebas. Ver `CLAUDE.md`.
