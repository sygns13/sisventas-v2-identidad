# CLAUDE.md — sisventas-v2/identidad

Guía para Claude Code en este repo. Spec: [`../../.specs/02-identidad/`](../../.specs/02-identidad/) (requirements, design, tasks). IdP: ADR-002 (Keycloak). Estructura de repos: ADR-018 (`../../.specs/adr/`).

## Qué es

Identidad de la v2: Keycloak 26.8.2 (realm `sisventas` + Organizations), configuración del realm como código, *mappers* (`tenant`, `roles`, `aud`) y servicio Go `authz` (ForwardAuth). La verificación de JWT en los servicios vive en `libs-go/auth`.

## Comandos

Requiere el repo hermano `../plataforma` (compose, `.env`, `versions.env`, certificados mkcert). Las tareas de aquí delegan en `task -d ../plataforma identidad:*`.

- `task up` — infra + observabilidad + perfil `identidad` (Keycloak, Mailpit) y aplica el realm (`= task up:identidad` en plataforma).
- `task import` — reaplica `realm/` completo (keycloak-config-cli) + paso FGAP (`realm-fgap/`). Idempotente.
- `task test` — `scripts/pruebas.ps1`: discovery/JWKS desde el host, `humo.js`, `recuperacion.js` (Mailpit), `fuerza-bruta.js`, idempotencia (snapshot antes/después de reimportar), `ratelimit.js`. Una sola: `task k6 -- humo.js`.
- `task reset` — borra la database `identidad` (y la recrea como el init) para probar desde cero; luego `task up`.
- `task logs`; `gitleaks detect` — escaneo de secretos.
- Spike T2 (desde `spike/`): `powershell -ExecutionPolicy Bypass -File scripts\verificar.ps1` y `scripts\carga.ps1 -Escenario <n> ...`. Ver `spike/README.md`.
- URLs locales: `https://auth.sisventas.localhost` (IdP y consola de admin, usuario `SV_IDP_ADMIN_USER`/`SV_IDP_ADMIN_PASSWORD` de `plataforma/.env`), `https://mail.sisventas.localhost` (Mailpit).

## Arquitectura

- `compose.identidad.yaml` (perfil `identidad`): `keycloak` (un nodo: `KC_CACHE=local`, heap 256m–512m, `mem_limit` 1,5g, `KC_HOSTNAME=https://auth.<dominio>`, backchannel dinámico: los contenedores pueden usar `http://keycloak:8080`; database `identidad` con `identidad_owner`; logs JSON con eventos de login a INFO) y `mailpit`. Jobs con perfil propio (`up --wait` no los cuenta; `run --rm --no-deps`): `kc-config` y `kc-fgap` (`identidad-import`), `kc-pruebas` (`identidad-pruebas`, k6; `auth.<dominio>` → `host-gateway`, TLS verificado con la CA de mkcert).
- `realm/sisventas.yaml`: ÚNICO archivo del realm, importado siempre completo (estado remoto de config-cli: lo que se quita del archivo se borra del realm). Secretos y valores por entorno con `$(env:VAR)`; las variables se pasan en `environment` de `kc-config`. Perfil de usuario como componente `declarative-user-profile`.
- Sin organizaciones en el realm, KC salta el paso Organization (formulario único email+contraseña); con al menos una, login en dos pasos (R55). Las pruebas crean una organización temporal.
- `realm-fgap/aplicar.js`: paso REST posterior a config-cli (config-cli no aplica FGAP v2). T3: verifica `adminPermissionsEnabled`; T4: permisos de `svc-organizacion`.
- `pruebas/`: k6 (`lib.js`: login PKCE contra el formulario, Admin API, Mailpit). Las peticiones a la URL pública van con `web.get/post` (pausa de 250 ms) para no chocar con `sv-ratelimit-login`. Hasta T4 usan el cliente nativo `account-console`.
- `spike/` (T2): verificación de capacidades; queda como referencia (R51).
- Pendiente: clientes/roles/mappers (T4), `authz/` (T6), runbook (T8).

## Reglas de oro

- No modificar nada fuera de `sisventas-v2/`. El legado (`Angular-Frontend`, `Java-Backend`, `bd`) es solo lectura.
- Sin secretos en git: `.env`, certificados y llaves están en `.gitignore`; `gitleaks detect` debe salir limpio. No copiar secretos del legado.
- E/S no bloqueante, deadlines y cancelación (ADR-007). Multiempresa: tenant del token + RLS (ADR-005).
- Si una decisión no está en la spec o en una ADR aceptada: detenerse y preguntar.
- Rama principal `master`. Una tarea de `tasks.md` = una rama `tarea/<spec>-<Tn>` = un PR. Commits convencionales. Sin merge sin revisión del usuario.
- Al terminar una tarea: marcar la casilla en `.specs/<spec>/tasks.md`, actualizar `trazabilidad.md`/`preguntas.md` si corresponde y este archivo si cambian comandos o convenciones.
