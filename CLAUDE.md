# CLAUDE.md — sisventas-v2/identidad

Guía para Claude Code en este repo. Spec: [`../../.specs/02-identidad/`](../../.specs/02-identidad/) (requirements, design, tasks). IdP: ADR-002 (Keycloak). Estructura de repos: ADR-018 (`../../.specs/adr/`).

## Qué es

Identidad de la v2: Keycloak 26.8.2 (realm `sisventas` + Organizations), configuración del realm como código (clientes, roles, *mappers* `tenant`/`roles`/`aud`, FGAP de `svc-organizacion`) y servicio Go `authz` (destino de ForwardAuth de Traefik, T6). La verificación de JWT en los servicios vive en `libs-go/auth`; `authz` la usa tal cual.

## Comandos

Requiere el repo hermano `../plataforma` (compose, `.env`, `versions.env`, certificados mkcert). Las tareas de aquí delegan en `task -d ../plataforma identidad:*`.

- `task up` — infra + observabilidad + perfil `identidad` (Keycloak, Mailpit), aplica el realm y levanta `authz` (`= task up:identidad` en plataforma). `task authz:up` — reconstruye y levanta solo `authz`.
- `task import` — reaplica `realm/` completo (keycloak-config-cli) + paso FGAP (`realm-fgap/`). Idempotente.
- `task test` — `scripts/pruebas.ps1`: discovery/JWKS desde el host, `semilla.js`, `humo.js`, `claims.js` (contrato de tokens, design §2.1), `mfa.js`, `seleccion.js` (H-IDN-10), `fgap.js` (`svc-organizacion` sin escalada), `recuperacion.js` (Mailpit), `fuerza-bruta.js`, idempotencia (snapshot antes/después de reimportar, incluye FGAP), `ratelimit.js`. Una sola: `task k6 -- claims.js` (las de T4 requieren antes `task k6 -- semilla.js`).
- `task test:borde` — `scripts/pruebas-borde.ps1` (T6; requiere `../ping`): corre `task borde:verificar` de plataforma (toda ruta `/api`/`/graphql` con `sv-ratelimit` y luego `sv-forwardauth`, R143/R144), levanta `authz`, `ping` y el eco, y corre `semilla.js`, `borde.js` (401 en el borde sin token o con tokens falsos, cabeceras `X-*` en el servicio (también que no lleguen alias tipo `X_Tenant_Id`), `/graphql` y `/graphql/ws`, `ping` directo sin Traefik con token falso → 401, RLS y 403 por Traefik) y `verify-carga.js` (200 req/s durante 110 s sobre `http://authz:8080/verify`, p99 < 5 ms; desde los 35 s, rotación planificada (clave pasiva → refresco → activa) y luego de emergencia (`kid` desconocido), sin errores, R145; `SV_CARGA_RPS` cambia la tasa). Una sola: `task k6 -- borde.js` (con el eco: `task -d ../plataforma identidad:eco:up`).
- Go (`authz`, módulo en la raíz): `task build`, `task test:go` (una: `task test:go -- -run TestVerify_Cabeceras ./internal/authz`), `task test:race` (contenedor), `task lint` (golangci-lint en contenedor; `gofmt -l .`).
- `task reset` — borra la database `identidad` (y la recrea como el init) para probar desde cero; luego `task up`.
- `task logs`; `gitleaks detect` — escaneo de secretos.
- Spike T2 (desde `spike/`): `powershell -ExecutionPolicy Bypass -File scripts\verificar.ps1` y `scripts\carga.ps1 -Escenario <n> ...`. Ver `spike/README.md`.
- URLs locales: `https://auth.sisventas.localhost` (IdP y consola de admin, usuario `SV_IDP_ADMIN_USER`/`SV_IDP_ADMIN_PASSWORD` de `plataforma/.env`), `https://mail.sisventas.localhost` (Mailpit).

## Arquitectura

- `compose.identidad.yaml` (perfil `identidad`): `keycloak` (un nodo: `KC_CACHE=local`, heap 256m–512m, `mem_limit` 1,5g, `KC_HOSTNAME=https://auth.<dominio>`, backchannel dinámico: los contenedores pueden usar `http://keycloak:8080`; database `identidad` con `identidad_owner`; logs JSON con eventos de login a INFO) y `mailpit`. Jobs con perfil propio (`up --wait` no los cuenta; `run --rm --no-deps`): `kc-config` y `kc-fgap` (`identidad-import`), `kc-pruebas` (`identidad-pruebas`, k6; `auth.<dominio>` y `app.<dominio>` → `host-gateway`, TLS verificado con la CA de mkcert; en `sv-edge` llega directo a `authz:8080` y `ping:8080`).
- `authz` (perfil `identidad-authz`; design §4, ADR-019): `cmd/authz/main.go` (config `SV_*` + `SV_IDP_*` → `auth.NewVerifier` sin política → `httpx`; `authz salud` = healthcheck distroless) e `internal/authz` (`GET /verify`). Si el token sirve responde 200 con `X-User-Id` (sub), `X-Tenant-Id` (solo si hay empresa), `X-Roles` (coma) y `X-Request-Id` (lo pone httpx: el entrante válido o uno nuevo). Si no, `auth.EscribirError`: 401/503 RFC 9457, la misma respuesta que los servicios. Métricas `authz.verify{resultado,motivo}` y `authz.verify.duration` (s). Log de acceso solo WARN+ salvo `SV_AUTHZ_LOG_ACCESO=true` (R142). Perfil propio porque su `/health/ready` exige el JWKS del realm: `task up:identidad` lo levanta después de importar. Traefik lo llama con `sv-forwardauth` (`plataforma/traefik/dinamico/middlewares.yml`); los servicios agregan `sv-ratelimit@file,sv-forwardauth@file` a su router, en ese orden (R143). `Dockerfile` (contexto adicional `libs-go`; `.dockerignore` deja solo el módulo Go) y CI con `go.yml` (`servicio: identidad`, R137).
- `eco` (perfil `identidad-e2e`): `traefik/whoami` en `https://app.<dominio>/api/eco` con `sv-ratelimit` + ForwardAuth, solo para las pruebas del borde (R134).
- `realm/sisventas.yaml`: ÚNICO archivo del realm, importado siempre completo (estado remoto de config-cli: lo que se quita del archivo se borra del realm). Secretos y valores por entorno con `$(env:VAR)`; las variables se pasan en `environment` de `kc-config`. Perfil de usuario como componente `declarative-user-profile`.
- Sin organizaciones en el realm, KC salta el paso Organization (formulario único email+contraseña); con al menos una, login en dos pasos (R55). `semilla.js` deja las organizaciones A y B; `humo.js` y `recuperacion.js` crean además una temporal (corren solas en un realm vacío).
- Clientes: `sisventas-spa` (público, PKCE S256, `https://app.<dominio>/*`), `sisventas-api` (bearer-only, dueño de los 6 roles de empresa), `svc-organizacion|facturacion|reportes|migracion|ventas|compras` (`client_credentials`; secretos `SV_IDP_CLIENT_<SVC>_SECRET` de `plataforma/.env`). `svc-pronostico` diferido (R22). Todos con `fullScopeAllowed=false`: los roles del token salen de `scopeMappings`/`clientScopeMappings`. Tokens `svc-*`: `aud=sisventas-api`, `azp`, sin `tenant` ni `roles` (permisos por `azp`, los define cada spec).
- Scopes: `sv-aud`, `sv-roles` (solo realm → `roles`), `sv-tenant` (por defecto: membresía + grupos de organización → `tenant`) y el nativo `organization` con *mapper* a `tenant`. Roles por defecto: solo `account` `view-profile` + `manage-account`.
- `realm-fgap/aplicar.js`: paso REST posterior a config-cli (config-cli no aplica FGAP v2). Estado deseado de `pol-svc-organizacion` y `perm-svc-org-*` (Users y Organizations completos; `map-role` solo sobre roles de `sisventas-api`); idempotente (no escribe si coincide). Los roles `query-*` van en `realm/` (usuario `service-account-svc-organizacion`).
- `pruebas/`: k6 (`lib.js`: login PKCE con `sisventas-spa` contra el formulario, TOTP, `prompt=none`, Admin API, Mailpit). Las peticiones a la URL pública van con `web.get/post` (pausa de 250 ms) para no chocar con `sv-ratelimit-login`. `semilla.js`: datos SINTÉTICOS solo local/CI (organizaciones A/B `…e00a`/`…e00b`, grupos `rol-*`, usuarios `.test`), fuera de `realm/`; las contraseñas se ponen al azar en cada prueba (`prepararUsuario`), nunca en git ni `.env`. Pruebas del borde (T6): `borde.js` (arma tokens falsos con `segmentoJWT`/`firmarHS256` de `lib.js`) y `verify-carga.js` (escenarios `carga` y `rotacion`; agrega dos claves `prueba-rotacion-t6-*` y las borra en `teardown`; `handleSummary` imprime los percentiles, por eso corre con `K6_SUMMARY=compact`).
- `spike/` (T2): verificación de capacidades; queda como referencia (R51).
- Pendiente: runbook (T8).

## Reglas de oro

- No modificar nada fuera de `sisventas-v2/`. El legado (`Angular-Frontend`, `Java-Backend`, `bd`) es solo lectura.
- Sin secretos en git: `.env`, certificados y llaves están en `.gitignore`; `gitleaks detect` debe salir limpio. No copiar secretos del legado.
- E/S no bloqueante, deadlines y cancelación (ADR-007). Multiempresa: tenant del token + RLS (ADR-005).
- Si una decisión no está en la spec o en una ADR aceptada: detenerse y preguntar.
- Rama principal `master`. Una tarea de `tasks.md` = una rama `tarea/<spec>-<Tn>` = un PR. Commits convencionales. Sin merge sin revisión del usuario.
- Al terminar una tarea: marcar la casilla en `.specs/<spec>/tasks.md`, actualizar `trazabilidad.md`/`preguntas.md` si corresponde y este archivo si cambian comandos o convenciones.
