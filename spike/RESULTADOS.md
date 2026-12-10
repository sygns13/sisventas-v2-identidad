# Spike 02-identidad T2 — resultados

> Fecha: 2026-12-09/10 · Keycloak **26.8.2** (`quay.io/keycloak/keycloak:26.8.2`, última estable, publicada 2026-11-05) · keycloak-config-cli **6.6.0** (`6.6.0-26.8.1`) · PostgreSQL 18.7 · k6 2.4.0
> Entorno: PC de desarrollo (24 CPU lógicas, 32 GB, Docker Desktop 29.5.3). Los límites de CPU/memoria del VPS se simulan con `docker update`.
> Reproducir: `scripts\verificar.ps1` (a, a2, b, c, e) y `scripts\carga.ps1` (d). Salidas crudas en `resultados/`.
> **Ampliación a2 (2026-12-10):** usuario en varias empresas con selección en el SPA y roles por empresa (R53–R55). Cambia (a) y (e): ver §(a2). Las secciones (a) y (e) describen el estado de T2.

## Resumen

| # | Capacidad | Resultado | Evidencia |
|---|---|---|---|
| a | Claim `tenant_id` desde la organización | ✅ **Nativo, sin scripts**: *Organization Membership mapper* con `claim.name=tenant_id`, `multivalued=false`, sin id ni atributos → `"tenant_id": "<alias>"`. Requiere **alias de la organización = UUID del tenant** (el alias es inmutable). O2 (atributo de usuario) también funciona | `a-claims.txt` |
| b | Administración restringida por organización para `svc-organizacion` | ❌ **No nativo**. FGAP v2 restringe por usuario (UUID) o por tipo completo, no por membresía. Sí se puede impedir la escalada (`platform-admin`, `realm-admin`) | `b-fgap-*.txt` |
| c | Importación idempotente del realm | ✅ con keycloak-config-cli (3 importaciones, mismo estado). ⚠️ Los permisos FGAP v2 **no** se pueden aplicar con config-cli (403) → paso REST aparte. ⚠️ Una importación parcial borra lo que no lista | `c-idempotencia.txt`, `c-fgap-config-cli.txt` |
| d | Memoria en reposo y con 20 logins/s | ✅ con heap acotado. Ver tabla (d). Por defecto la JVM toma el % de la RAM visible | `d-*.txt`, `memoria-*.csv` |
| a2 | Usuario en varias empresas: selección en el SPA, cambio sin logout, roles por empresa | ✅ re-autorización silenciosa `prompt=none` + `organization:<alias>`; roles por **grupos de organización**; claim estructurado `tenant`. ⚠️ Una empresa activa por sesión SSO | `a2-*.txt`, `a-claims.txt` |
| e | MFA TOTP por rol y por atributo de la organización | ✅ por rol. ⚠️ **Por atributo de la organización: no nativo** → indicador `mfa_requerido` en el usuario, sincronizado por Organización. 11/11 casos | `e-mfa.txt` |

## (a) Claim `tenant_id`

Variantes probadas con tokens reales (flujo de navegador + PKCE, cliente `sisventas-spa`):

| Variante | Token (access) | Notas |
|---|---|---|
| **O1' — alias = tenant** (`sv-tenant-alias`) | `"tenant_id": "01938f00-…-e00a"` (string) | Sale aunque el cliente no pida el scope `organization`. Usuario en **2 organizaciones → claim ausente** (falla cerrado: `libs-go/auth` responde 401, IDN-R1). El alias **no se puede cambiar** (`400 Cannot change the alias`) y el `id` de la organización lo genera KC (se ignora el enviado) |
| O1 con id + atributos (`sv-org-detalle`) | `"org": {"<alias>": {"id": "772d…", "tenant_id": ["…"], "ruc": ["…"], …}}` | Anidado y con arreglos; aplanarlo exige un *script mapper* |
| *Script mapper* para normalizar | — | Feature `SCRIPTS` = **preview**, apagada, y exige desplegar un JAR. **Descartado** |
| Scope estándar `organization` | `"organization": ["<alias>"]` | Arreglo; no es `tenant_id` |
| O2 — atributo de usuario (`sv-tenant-o2`) | `"tenant_id_o2": "01938f00-…-e00a"` | Funciona. En KC 26 el atributo debe declararse en el perfil de usuario (los no declarados se descartan en silencio). Duplica la fuente de verdad (membresía + atributo) y Organización debe mantenerlos iguales |

Otros hallazgos (para T4):
- `roles` plano: un *mapper* de roles del cliente `sisventas-api` y otro de roles de realm con el mismo `claim.name=roles` **se fusionan** en un arreglo. Incluyen los roles por defecto (`offline_access`, `uma_authorization`, `default-roles-sisventas`): T4 debe quitarlos del rol compuesto por defecto o filtrarlos.
- `aud` = `["sisventas-api", "account"]`: `account` viene del scope por defecto `roles`. `libs-go/auth` valida que `aud` **contenga** `sisventas-api`; T4 puede quitarlo.
- El scope `organization:<alias>` (selección de empresa) devolvió `invalid_scope` con alias UUID. Solo importa si un usuario pertenece a varias empresas (P-SEG-05); no verificado a fondo.

## (b) Permisos finos de administración (FGAP v2) para `svc-organizacion`

FGAP v2 está activo por defecto en 26.8. Tipos de recurso: Users, Groups, Clients, Roles y **Organizations** (`view`, `manage`; desde 26.7). La cuenta de servicio necesita el scope `kc-admin-api` y los roles `query-users`, `query-groups` y `query-organizations` (sin ellos todo da 403).

| Operación con token de `svc-organizacion` | `grupo-org` (grupo interno de la org A + org A) | `usuario` (UUIDs de los miembros de A + org A) | `todos` (tipo completo Users + Organizations) |
|---|---|---|---|
| Ver / editar / reset de contraseña / rol en usuario de A | 403 ❌ | 200/204 ✅ | 200/204 ✅ |
| Lo mismo en usuario de B | 403 ✅ | 403 ✅ | 200/204 ⚠️ |
| Crear usuario | 403 | 403 | 201 |
| Agregar/quitar miembros de la org B | 403 | 403 | 201/204 ⚠️ |
| Editar org B / crear org | 403 | 403 | 204/201 ⚠️ |
| Asignar `platform-admin` o `realm-admin`; leer los permisos FGAP | 403 ✅ | 403 ✅ | 403 ✅ |
| Listar miembros de A / buscar usuarios / contar | 200 **vacío** | 200 **vacío** | 200 **vacío** |

Conclusiones:
- **No hay restricción por organización.** El permiso sobre el grupo interno de la organización no alcanza a sus miembros: la API de grupos tampoco ve los grupos de organización (`Cannot manage organization related group via non Organization API`). La documentación de 26.8 no describe ningún mecanismo por membresía.
- **Por UUID de usuario** sí aísla, pero la lista es estática y crear usuarios exige `manage` sobre todo el tipo. Mantener la lista requiere administrar el cliente `admin-permissions`, que equivale a ser admin del realm. **No escala.**
- **Escalada bloqueada:** con `map-role` limitado a los 6 roles de `sisventas-api`, la cuenta no puede asignar `platform-admin` ni roles de `realm-management`, ni leer o cambiar los permisos.
- **Búsquedas y listados** filtrados por FGAP devuelven vacío; el acceso directo por id funciona. Con `view-users` sí listan, pero ese rol se salta FGAP. Organización debe tener su propio índice `sub ↔ tenant` (design §1 ya le asigna el perfil del usuario).
- → Se aplica la **mitigación de design §10**: `svc-organizacion` con permisos de tipo completo (Users: `view`, `manage`, `map-roles`, `reset-password`, `manage-group-membership`; Organizations: `view`, `manage`), `map-role` solo sobre los roles de `sisventas-api`, y Organización valida el tenant antes de cada llamada + auditoría (eventos de administración).

## (c) Importación del realm como código

- **keycloak-config-cli 6.6.0** contra KC 26.8.2: 3 importaciones seguidas dejan el mismo estado. Hashes de `realm`, `orgs` y `usuarios_sin_fecha_cred` iguales (`c-idempotencia.txt`). Primera importación ~15 s, siguientes ~6 s.
- Importa organizaciones con **atributos y miembros**, clientes, scopes, *mappers*, flujos de autenticación con condiciones, roles de cliente y usuarios.
- ⚠️ La clave `userProfile` de nivel superior se **ignora en silencio**. El perfil declarativo va como componente `org.keycloak.userprofile.UserProfileProvider` con `kc.user.profile.config` (JSON).
- ⚠️ A los usuarios declarados con `credentials` se les reescribe la contraseña en cada corrida (cambia `createdDate`). No afecta a T3: el realm no lleva usuarios (solo los sintéticos de local/CI).
- ❌ **Permisos FGAP v2:** config-cli intenta actualizar el cliente de sistema `admin-permissions` → `403 Forbidden`. La exportación parcial sí los incluye (`authorizationSettings`), pero los permisos sobre roles concretos usan **UUIDs del servidor**, no portables. → T3 necesita un paso REST idempotente después de la importación, que resuelva los roles por nombre.
- ⚠️ **Importación parcial destructiva:** con el estado remoto activado (valor por defecto), importar un archivo que no lista los clientes **borró** `sisventas-spa`, `sisventas-api` (con sus roles) y `svc-organizacion`, aunque la corrida terminó en error. Reimportar `realm/` los restauró. → En T3, **un solo conjunto de archivos por realm** importado siempre completo, o `import.managed.*=no-delete` donde haga falta (`c-fgap-config-cli.txt`).
- Terraform: no probado (no instalado; config-cli cubre la necesidad).

## (d) Memoria y CPU

Hash de contraseñas por defecto en 26.8: **Argon2id** (memoria 7 MiB, 5 iteraciones, paralelismo 1). Carga: 20 logins/s × 2 min, flujo completo (GET `/auth` → POST del formulario → canje del code), 2400 logins por corrida.

Cada escenario: recrear Keycloak → 60 s → reposo (60 s) → carga en **frío** (JIT sin calentar) → carga en **caliente** (misma instancia). Memoria = uso del contenedor según `docker stats` (MiB). Resumen en `d-resumen.txt`.

| Escenario | Reposo | Carga en frío: memoria máx · CPU media / máx · p95 del login · logins OK | Carga en caliente: memoria máx · CPU media · p95 · OK | Tras la carga |
|---|---|---|---|---|
| `defecto` (heap por defecto, `ispn`, sin límites) | 794 | 1520 · 0,8 / 1,9 núcleos · 32 ms · 2400/2400 | 1537 · 0,5 · 26 ms · 2400/2400 | 1537 (no la devuelve) |
| `xmx512` (`-Xms256m -Xmx512m`, `ispn`, sin límites) | 658 | 1155 · 1,1 / 6,3 · 39 ms · 2400/2400 | 1174 · 0,6 · 30 ms · 2400/2400 | 1172 |
| **`vps-1536`** (Xmx512, `local`, **2 CPU, límite 1,5 GiB**) | 654 | 1119 · 1,3 / 2,0 · **6,5 s** · 2102/2102 (298 descartadas) | 1131 · 0,8 · **34 ms** · 2400/2400 | 1130 |
| `vps-1024` (Xmx512, `local`, 2 CPU, límite 1 GiB) | 649 | **OOM-kill** a ~1017 · 451/1344 OK | (contenedor muerto) | — |

- **Por defecto la JVM dimensiona el heap con un % de la RAM visible.** Recién arrancado y con el realm vacío, el contenedor llegó a **2,7 GiB** sin límite (`memoria-reposo-vacio-defecto.csv`), y tras la carga no devuelve la memoria. En el VPS el heap debe fijarse siempre (`JAVA_OPTS_KC_HEAP`) y el contenedor debe tener límite (R38: los límites van en `01` T10).
- Con `-Xmx512m`: **~650 MiB en reposo** y **~1,15 GiB en carga**; el resto es memoria fuera del heap (metaspace, hilos, Argon2 de 7 MiB por hash en curso).
- **Límite de 1 GiB: insuficiente.** En frío con 2 CPU se forma cola, se acumulan hashes Argon2 concurrentes y el kernel mata el proceso. **1,5 GiB: estable.**
- **CPU:** en caliente, 20 logins/s usan ~0,6–0,8 núcleos (p95 < 35 ms). En **frío con 2 CPU** el JIT compite con Argon2: p95 de 6,5 s y 12 % de iteraciones descartadas durante ~1 min, y luego se normaliza. Coincide con la guía oficial: 20/s ≈ 1,3 vCPU + 150 % de margen ≈ 3 vCPU para absorber picos y arranques.
- **Recomendación para `01` T10** (PROPUESTA, depende de P-GEN-06): Keycloak con `-Xms256m -Xmx512m`, `KC_CACHE=local`, `mem_limit` **1,5 GiB** (reserva ~700 MiB), `cpus` 2 (mínimo; 3 si el VPS lo permite). 20 logins/s es muy superior al uso real esperado (pocas empresas, logins al inicio de turno).

Referencia oficial (guía "Concepts for sizing CPU and memory resources", 26.8): 1 vCPU por cada 15 logins/s con contraseña (Argon2), 150 % de margen para picos; base ~1250 MB por instancia; en contenedor el heap es el 70 % del límite + ~300 MB fuera del heap.

## (e) MFA TOTP condicional (H-IDN-09)

Flujo `browser-sv`: usuario+contraseña → subflujos condicionales:

| Subflujo | Condiciones (AND) | Resultado |
|---|---|---|
| `mfa-plataforma` | rol `platform-admin` | TOTP siempre |
| `mfa-owner` / `mfa-admin` | rol `sisventas-api.empresa-owner` / `empresa-admin` + atributo de usuario `mfa_requerido=true` + OTP aún no usado en este login | TOTP |
| `mfa-opcional` | usuario con OTP configurado + OTP aún no usado | TOTP (ofrecido a todos) |

Resultados (11/11 ✅): vendedor → token directo; admin de empresa sin MFA → token directo; owner/admin de empresa con MFA y `platform-admin` **sin TOTP → no hay token** (se exige configurarlo); tras configurarlo, nuevo login con **un solo** paso OTP (`conditional-credential` evita pedirlo dos veces); OTP incorrecto → sin token; vendedor que configura TOTP por voluntad → se le pide; al activar MFA la empresa B (atributo en su admin) → el siguiente login lo exige.

- ❌ **No hay condición nativa sobre atributos de la organización.** `conditional-user-attribute` con `include_group_attributes` **no** ve los grupos de organización (probado con un grupo de org con `mfa_requerido=true`: no exige TOTP).
- → **Propuesta:** el interruptor de la empresa vive en Organización (`03`), que sincroniza `mfa_requerido` en los usuarios `empresa-owner`/`empresa-admin` de esa empresa (atributo declarado en el perfil, editable solo por admin). Atributo también en la org, solo informativo.
- Restablecer el 2.º factor (H-IDN-09) = borrar la credencial `otp` del usuario por la Admin API (`svc-organizacion`; con FGAP `manage` sobre el usuario). Con permisos por UUID se verificó el `GET` de credenciales; el `DELETE` se prueba en `03` T6.

## (a2) Usuario en varias empresas (R53–R55)

Pedido: elegir la empresa **en el SPA después del login**, cambiarla **sin cerrar sesión**, y preguntar solo si el usuario tiene más de una. Decisiones del usuario: roles **por empresa** (R54) y login en dos pasos (R55).

**Flujo verificado** (`k6/a2-seleccion.js`, 13/13):
1. Login normal (`scope=openid`). Si el usuario tiene **una** empresa, el token ya trae `tenant` con ella. Si tiene varias, `tenant = {}` (`libs-go/auth` → 401 en las APIs de empresa).
2. El SPA lista las empresas del usuario con la **Account API** de KC: `GET /realms/sisventas/account/organizations` con el token del usuario → `[{name: razón social, alias: tenant_id}]`.
3. Al elegir, el SPA pide un token **sin contraseña**: `/auth?prompt=none&scope=openid organization:<alias>` (mismo PKCE, la cookie SSO autentica). El token trae `tenant = {<alias>: roles de esa empresa}`; el refresh lo conserva.
4. Cambiar de empresa = repetir 3 con otro alias. Un alias del que no es miembro → `login_required` (denegado).

**Claim `tenant` (R54)** — una sola clave = el `tenant_id`; adentro, los roles de `sisventas-api` de **esa** empresa:
```json
"tenant": { "01938f00-…-e00b": { "resource_access": { "sisventas-api": { "roles": ["vendedor"] } }, "groups": ["/rol-vendedor"] } },
"roles": ["offline_access", "uma_authorization", "default-roles-sisventas"]
```
- Roles por empresa = **grupos de la organización** (`rol-<rol>`) con el rol de cliente asignado + *Organization Group Membership mapper* (`addGroupRoleMappings=true`). Este *mapper* **no tiene claim propio**: se anida en el claim del *mapper* de membresía. Por eso el claim de empresa pasa a ser un objeto; un `tenant_id` plano **no** puede convivir con roles por empresa en 26.8.2.
- `roles` queda solo con roles de **realm** (`platform-admin`); T4 quita los de por defecto.
- Configuración (`realm/sisventas.yaml`): scope por defecto `sv-tenant` (membresía `claim.name=tenant`, JSON, `multivalued=false` + grupos). El scope **nativo** `organization` también lleva un *mapper* de membresía con `claim.name=tenant`: sin *mapper*, KC responde `invalid_scope` a `organization:<alias>`; con su *mapper* original (claim `organization`), los roles se anidaban allí y `tenant` desaparecía.
- `browser-sv` agrega el paso **Organization** (identity-first, condicional) antes del formulario: sin él, `prompt=none` con `organization:<alias>` da `login_required`. Efecto: login en dos pasos (email → contraseña).
- Roles quitados en KC: el siguiente refresh ya no los trae (`A:[]`).

**Hallazgos (a2):**
- **Una empresa activa por sesión SSO:** al elegir A, el refresh de un token emitido para B pasa a A (aunque su `scope` diga B). Dos pestañas no pueden operar en empresas distintas; el SPA debe sincronizar pestañas o recargar si `tenant` cambia.
- `organization:*` (o elegir antes de que exista selección) → `tenant` con **0 o 2** claves según el estado; nunca 1. `libs-go/auth` debe exigir **exactamente una** clave. El SPA nunca pide `organization:*`.
- Pedir un scope propio con *mapper* de membresía **junto** a `organization:<alias>` → `invalid_scope`: por eso `sv-tenant` es scope por defecto (no se pide).
- MFA: `conditional-user-role` **no ve** los roles que vienen de grupos de organización (roles efectivos del usuario = []). El MFA de empresa queda **solo** por el atributo `mfa_requerido` (Organización lo pone si el usuario es owner/admin en alguna empresa con MFA). `e-mfa.js` 11/11 con este flujo.
- config-cli 6.6.0 **ignora** `organizations[].groups`: los grupos se crean por la Admin API (`k6/semilla-grupos.js`; en producción, Organización). Si `sisventas-api` se recrea, sus roles cambian de id y los grupos pierden sus roles → re-sembrar.
- `svc-organizacion` (FGAP v2 tipo completo, `k6/a2-svc-grupos.js` 3/3): crea grupos de organización, les asigna roles de `sisventas-api`, agrega/quita miembros; agregar a un no miembro → 400; `platform-admin`/`realm-admin` en un grupo → 403. Puede operar en **cualquier** organización (igual que (b): validar en Organización, R47).
- Carga (20 logins/s, `-Xmx512m`, dos pasos): 2400/2400, p95 del POST de contraseña 26 ms, ~1,06 GiB (`d-carga20-a2-xmx512.txt`).
- La Account API necesita los roles de `account` (`view-profile`) en el token: T4 (`fullScopeAllowed=false`) debe conservarlos.

## Hallazgos para T3/T4 (no bloquean)

- `KC_CACHE=local` para un solo nodo. Con el valor por defecto (`ispn` + JDBC_PING), al recrear el contenedor el nodo nuevo buscó al anterior (registro viejo en la BD): *bootstrap* de ~20 s con **503** y *split-brain* momentáneo. Con `local`, *bootstrap* de 1,6 s.
- Fijar `KC_HOSTNAME` (el spike usa hostname dinámico) y HTTPS por Traefik: sin contexto seguro, KC avisa que las cookies no son `Secure`.
- `fullScopeAllowed` está **deprecado** (aviso en cada canje): T4 debe poner `false` en los clientes y asignar los roles por scope.
- Cuenta de servicio de administración: scope `kc-admin-api` + roles `query-*`.
- `GET /organizations?search=` no filtra por alias: buscar por alias con `q`/listado.

## Propuesta: opción del claim `tenant_id` (T2; actualizada por a2: claim `tenant`, R54)

**O1' — organización con `alias = tenant_id`** (UUID de la empresa en Organización), *Organization Membership mapper* con `claim.name=tenant_id`, `multivalued=false`, sin id ni atributos, en un scope por defecto de `sisventas-spa` (y de los clientes que emitan tokens de usuario).

- Nativo, sin scripts ni features *preview*; una sola fuente de verdad (la membresía).
- Inmutable (alias no editable) y falla cerrado si el usuario tiene 0 o ≥2 organizaciones.
- Cambio de diseño: `design.md` §2 decía `alias = RUC`; pasa a `alias = tenant_id`. El RUC queda como **atributo** `ruc` de la organización, `name` = razón social. Organización (`03`) crea la organización en KC después de generar el UUID (ADR-012).
- O2 queda descartada como primaria (doble fuente de verdad); sigue siendo el plan B si un futuro KC rompe el *mapper*.
