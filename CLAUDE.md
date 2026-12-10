# CLAUDE.md — sisventas-v2/identidad

Guía para Claude Code en este repo. Spec: [`../../.specs/02-identidad/`](../../.specs/02-identidad/) (requirements, design, tasks). IdP: ADR-002 (Keycloak). Estructura de repos: ADR-018 (`../../.specs/adr/`).

## Qué es

Identidad de la v2: Keycloak (realm `sisventas` + Organizations), configuración del realm como código, *mappers* (`tenant_id`, `roles`, `aud`) y servicio Go `authz` (ForwardAuth). La verificación de JWT en los servicios vive en `libs-go/auth`.

## Comandos

- `gitleaks detect` — escaneo de secretos.
- Spike T2 (desde `spike/`): `powershell -ExecutionPolicy Bypass -File scripts\verificar.ps1` (a, a2, b, c, e desde cero; siembra los grupos de organización) y `scripts\carga.ps1 -Escenario <n> ...` (d). `docker compose run` siempre con `--no-deps`. Ver `spike/README.md`.
- Pendiente: `task up:identidad` (T3), pruebas de integración (T4), `authz` (T6).

## Arquitectura

- `spike/` (T2): verificación desechable de capacidades de Keycloak.
- Pendiente: `realm/` + `compose.identidad.yaml` (T3), clientes/roles/mappers (T4), `authz/` (T6), runbook (T8).

## Reglas de oro

- No modificar nada fuera de `sisventas-v2/`. El legado (`Angular-Frontend`, `Java-Backend`, `bd`) es solo lectura.
- Sin secretos en git: `.env`, certificados y llaves están en `.gitignore`; `gitleaks detect` debe salir limpio. No copiar secretos del legado.
- E/S no bloqueante, deadlines y cancelación (ADR-007). Multiempresa: tenant del token + RLS (ADR-005).
- Si una decisión no está en la spec o en una ADR aceptada: detenerse y preguntar.
- Rama principal `master`. Una tarea de `tasks.md` = una rama `tarea/<spec>-<Tn>` = un PR. Commits convencionales. Sin merge sin revisión del usuario.
- Al terminar una tarea: marcar la casilla en `.specs/<spec>/tasks.md`, actualizar `trazabilidad.md`/`preguntas.md` si corresponde y este archivo si cambian comandos o convenciones.
