# Runbook — identidad (Keycloak + `authz`)

Operación del IdP de la v2 (02-identidad T8). Spec: `.specs/02-identidad/` (design §2, §8, §9). Comandos en PowerShell
(Windows) desde la raíz de este repo, salvo que se diga otra cosa. URL local del IdP: `https://auth.sisventas.localhost`
(`<kc>` abajo). Consola de administración: `<kc>/admin/` con `SV_IDP_ADMIN_USER`/`SV_IDP_ADMIN_PASSWORD` de
`../plataforma/.env`.

## 1. Levantar la identidad desde cero

Requisitos en la PC: Docker Desktop, `task` (go-task), `mkcert`, `git`, PowerShell 5.1+ (los instala o verifica
`task setup` de plataforma). Go solo para `task build`/`task test:go`.

1. Clonar los repos hermanos en una misma carpeta (los compose y Taskfiles usan rutas relativas `../`):

   ```powershell
   mkdir sisventas-v2; cd sisventas-v2
   git clone https://github.com/sygns13/sisventas-v2-plataforma.git plataforma
   git clone https://github.com/sygns13/sisventas-v2-libs-go.git libs-go      # authz compila contra libs-go
   git clone https://github.com/sygns13/sisventas-v2-identidad.git identidad
   git clone https://github.com/sygns13/sisventas-v2-ping.git ping            # solo para task test:borde
   ```

2. Entorno de plataforma (una vez): `cd plataforma; task setup`. Genera `.env` con contraseñas y secretos al azar
   (`SV_IDP_ADMIN_PASSWORD`, `SV_IDP_CLIENT_<SVC>_SECRET`, …) y el certificado mkcert `*.sisventas.localhost`.
   Nada de eso va a git. Si `.env` ya existe, `task env` solo agrega las variables nuevas.
3. `cd ..\identidad; task up`: infra + observabilidad + Keycloak + Mailpit (espera *healthy*), importa `realm/`
   (keycloak-config-cli) y el paso FGAP (`realm-fgap/`), y levanta `authz`. La primera vez tarda unos minutos (imágenes).
4. Verificar:
   - `task test`: pruebas del IdP. Debe terminar en `RESULTADO: todo OK`.
   - `task test:borde`: ForwardAuth por Traefik, cabeceras `X-*` y carga de `/verify` con rotación. Requiere `../ping`
     y tarda unos 3 min.
   - A mano: `<kc>/realms/sisventas/.well-known/openid-configuration` responde, y Mailpit (`https://mail.sisventas.localhost`)
     abre.
5. Para volver a empezar con el IdP vacío: `task reset` (borra solo la database `identidad`) y otra vez `task up`.
   Para bajar todo: `task -d ..\plataforma down`.

Problemas frecuentes:

| Síntoma | Causa / solución |
|---|---|
| `falta plataforma/.env (task env)` | Correr `task -d ..\plataforma setup` (o `env`) |
| `Falta el repo hermano ../identidad` | Los repos no están en la misma carpeta (paso 1) |
| `task up` espera y falla por `keycloak` | Al recrear el contenedor, KC tarda ~20 s con 503. Ver `task logs`; si la database quedó a medias, `task reset` y otra vez `task up` |
| `authz` no queda *healthy* | Su `/health/ready` exige el JWKS del realm: `task import` y luego `task authz:up` |
| `ratelimit.js` u otras pruebas dan 429 | `sv-ratelimit-login` (5/s por IP). Esperar unos segundos y repetir |
| El navegador no confía en `https://auth…` | `mkcert -install` (lo hace `task certs` de plataforma) y reiniciar el navegador |

## 2. Agregar una empresa (organización) mientras no exista el superadmin

Hasta que existan el superadmin (siguiente entregable) y `orgctl empresa crear` (03 T9), las empresas se dan de alta
solo en el IdP con:

```powershell
task empresa:agregar NOMBRE="Mi Empresa S.A.C." RUC=20123456789 DUENO=dueno@miempresa.pe `
  DUENO_NOMBRE="Ana" DUENO_APELLIDO="Pérez"     # opcionales: ID=<tenant_id>  MFA=false
```

Qué hace (`operacion/empresa-agregar.js`, k6 en el contenedor `kc-pruebas`, Admin API con el admin de `.env`). Son los
mismos pasos en el IdP que hará `orgctl` (03 design §6.1):

1. **Organización:** `alias` = `tenant_id` (UUIDv7 nuevo, o `ID` si se pasa; **el alias es inmutable**), `name` =
   razón social, atributos `ruc` y `mfa_obligatorio_admins` (`MFA`, por defecto `true`).
2. **Grupo de la organización** `rol-empresa-owner`, con el rol `empresa-owner` de `sisventas-api`. El rol vale solo en
   esa empresa (R54).
3. **Dueño:**
   - Si el email no existe, se crea el usuario (sin contraseña; con MFA, `mfa_requerido=true`).
   - Se le da la membresía y el grupo.
   - Si aún no tiene contraseña, se le envía la invitación (`execute-actions-email`: verificar email, crear contraseña
     y, con MFA, configurar TOTP; el enlace vence a las 12 h). Con el enlace vencido, repetir el comando: lo reenvía.
   - Un usuario que ya tiene contraseña no recibe nada: entra con su cuenta y elige la empresa (H-IDN-10).

Es idempotente: busca la organización por `ruc` (y por `alias` si se da `ID`) y al dueño por email. Si el `ruc` ya
pertenece a otra organización, o el `ID` ya existe con otro `ruc`, falla sin tocar nada. La salida termina con
`EMPRESA tenant_id=… org_id=… dueno_id=…`. **Anotar el `tenant_id`:** es el UUID de la empresa que usará Organización
(`orgctl` lo reutiliza: busca por `ruc`, R159). La prueba es la sección 4b de `task test`.

- **Correo:** en local llega a Mailpit. En producción necesita el SMTP real (§6).
- **Sin poder correr el task** (otro entorno, admin con MFA): seguir los mismos pasos con la Admin API, como en el script:
  `POST /admin/realms/sisventas/organizations` → `POST …/organizations/{id}/groups` → `POST …/groups/{g}/role-mappings/clients/{sisventas-api}` → `POST /admin/realms/sisventas/users` → `POST …/organizations/{id}/members` → `PUT …/organizations/{id}/groups/{g}/members/{user}` → `PUT /users/{user}/execute-actions-email?client_id=sisventas-spa&redirect_uri=https://app.<dominio>/`.
- **Agregar otros usuarios a la empresa** (vendedor, cajero…): todavía no hay pantalla. Por consola o API: membresía
  + grupo `rol-<rol>` de la organización (crearlo con su rol de `sisventas-api` si falta) + invitación. Nunca asignar
  `platform-admin` a un usuario de empresa (IDN-R4).
- **Quitar una empresa:** deshabilitar la organización (`enabled=false`) en lugar de borrarla. Borrarla elimina sus
  grupos y membresías, y su `alias` no se puede recuperar.

## 3. Rotar las claves de firma (design §8, R145)

Los tokens se firman con RS256 (proveedor `rsa-generated` del realm). Los verificadores (`authz` y los servicios, con
`libs-go/auth`) guardan en caché el JWKS:

- lo refrescan cada `SV_IDP_JWKS_REFRESCO` (15 min);
- ante un `kid` desconocido lo descargan otra vez, como máximo una vez cada `SV_IDP_JWKS_REFRESCO_MIN` (30 s).

Vida del access token: 10 min. Los refresh tokens van con otra clave (HS512, `hmac-generated`) y no cambian en esta
rotación.

Dónde: consola → realm `sisventas` → *Realm settings* → *Keys*. La pestaña *Keys list* muestra `kid`, prioridad y
estado; en *Providers* se agregan y editan. KC firma con la clave **activa de mayor prioridad**; las claves pasivas solo
verifican y siguen publicadas en el JWKS. Ver la prioridad actual en *Keys list* (la de fábrica es 100).

### 3.1 Planificada (sin rechazar ningún token)

1. *Add provider* → `rsa-generated`:
   - nombre `rsa-AAAAMMDD`;
   - *Priority* mayor que la actual (p. ej. 200);
   - *Enabled* ON, **Active OFF**;
   - *Algorithm* RS256, tamaño 2048.

   La clave nueva queda **pasiva**: aparece en `<kc>/realms/sisventas/protocol/openid-connect/certs` pero no firma.
2. Esperar **al menos 20 min** (`SV_IDP_JWKS_REFRESCO` 15 min + 5 de margen): para entonces todos los verificadores ya la
   descargaron en su refresco periódico.
3. Editar el proveedor nuevo → **Active ON**. Desde ese momento los tokens nuevos salen con su `kid`.
4. Pasar la clave anterior a **Active OFF** (pasiva): sigue verificando los tokens vigentes.
5. Esperar **al menos 25 min** (2 × la vida del access token + margen) y deshabilitar o borrar el proveedor anterior.

Comprobar con `task test:borde`: `verify-carga.js` hace esta misma secuencia bajo carga y exige 0 errores. Si un
servicio se reinició en medio, no importa: al arrancar descarga el JWKS completo.

### 3.2 De emergencia (clave comprometida)

1. *Add provider* → `rsa-generated` con prioridad mayor que todas, *Enabled* ON y **Active ON** de una vez.
2. **Borrar** el proveedor comprometido (no basta con pasarlo a pasivo: seguiría en el JWKS y sus firmas valdrían).
3. Cortar ya la caché de los verificadores; si no, aceptan la clave borrada hasta su próximo refresco (≤ 15 min):
   `task authz:up` y reiniciar los servicios (`docker restart sisventas-v2-<svc>-1`). Al arrancar descargan el JWKS
   nuevo.
4. Efectos esperados:
   - los access tokens firmados con la clave borrada dan 401; el SPA los renueva con su refresh token, que no cambia;
   - el primer token con el `kid` nuevo hace que cada verificador descargue el JWKS;
   - si en los 30 s anteriores ya hubo una descarga por otro `kid` desconocido (p. ej. tokens falsos), **hasta 30 s de
     401** con tokens buenos (H-IDN-02, aceptado).
5. Si el compromiso pudo incluir sesiones: *Sessions* → *Sign out all active sessions* del realm. Revisar los eventos
   (§5) desde la fecha sospechada.

## 4. Resetear al administrador

`KC_BOOTSTRAP_ADMIN_*` solo crea el admin del realm `master` cuando no existe ninguno. Cambiar la contraseña en `.env`
**no** cambia la del admin existente.

- **Si alguien puede entrar a la consola:** `master` → *Users* → el admin → *Credentials* → *Reset password* (no
  temporal). Si se cambia la de `SV_IDP_ADMIN_USER`, actualizar `SV_IDP_ADMIN_PASSWORD` en `../plataforma/.env`:
  `kc-config`, `kc-fgap` y las pruebas la usan.
- **Si nadie puede entrar:** crear un admin temporal con el comando de recuperación de KC 26 (`bootstrap-admin`),
  desde `../plataforma` (funciona con el IdP levantado; sin `--optimized`: la imagen no viene preconstruida y con esa opción el comando falla):

  ```powershell
  $env:SV_ADMIN_TEMPORAL_PASSWORD = "Tmp-" + [guid]::NewGuid().ToString('N')   # solo en esta sesión
  docker compose --env-file versions.env --env-file .env -f compose.yaml -f compose.identidad.yaml `
    --profile identidad run --rm --no-deps -e SV_ADMIN_TEMPORAL_PASSWORD keycloak `
    bootstrap-admin user --username admin-temporal --password:env SV_ADMIN_TEMPORAL_PASSWORD
  $env:SV_ADMIN_TEMPORAL_PASSWORD   # para entrar
  ```

  Luego:
  1. Entrar a `<kc>/admin/` con `admin-temporal`.
  2. Resetear la contraseña del admin real (o crear uno nuevo con el rol `admin` de `master`) y dejarla en `.env`.
  3. **Borrar `admin-temporal`** y cerrar la sesión de PowerShell (borra la variable).

  En producción, el admin real lleva MFA (design §8).

## 5. Exportar los eventos de auditoría (IDN-NF7)

El realm guarda los eventos de login (`LOGIN`, `LOGIN_ERROR`, `USER_DISABLED_BY_TEMPORARY_LOCKOUT`, `CODE_TO_TOKEN`,
`CLIENT_LOGIN`, `UPDATE_PASSWORD`…) y los de administración, **30 días en la BD**, sin cuerpos de petición
(`adminEventsDetailsEnabled=false`). Además los escribe como logs JSON del contenedor (logger `org.keycloak.events`, nivel
INFO).

**Por Admin API** (filtros: `dateFrom`/`dateTo` `AAAA-MM-DD`, `type`, `user`, `client`; para administración,
`operationTypes`, `resourceTypes`, `authUser`). Paginar con `first`/`max`:

```powershell
$kc = 'https://auth.sisventas.localhost'
$cfg = @{}; Get-Content ..\plataforma\.env | Where-Object { $_ -match '^SV_IDP_ADMIN_(USER|PASSWORD)=' } |
  ForEach-Object { $k, $v = $_ -split '=', 2; $cfg[$k] = $v }
$tok = (Invoke-RestMethod -Method Post "$kc/realms/master/protocol/openid-connect/token" -Body @{
  grant_type = 'password'; client_id = 'admin-cli'; username = $cfg.SV_IDP_ADMIN_USER; password = $cfg.SV_IDP_ADMIN_PASSWORD }).access_token
$h = @{ Authorization = "Bearer $tok" }
$desde = (Get-Date).AddDays(-7).ToString('yyyy-MM-dd')
Invoke-RestMethod "$kc/admin/realms/sisventas/events?dateFrom=$desde&first=0&max=10000" -Headers $h |
  ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 eventos-login.json
Invoke-RestMethod "$kc/admin/realms/sisventas/admin-events?dateFrom=$desde&first=0&max=10000" -Headers $h |
  ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 eventos-admin.json
```

Los archivos exportados tienen IPs e ids de usuario: guardarlos fuera del repo y borrarlos al terminar. Para más de 30
días, exportar con esa frecuencia.

**Desde los logs del contenedor** (lo que quede en el log de Docker):

```powershell
docker logs sisventas-v2-keycloak-1 2>&1 | Select-String '"loggerName":"org.keycloak.events"' |
  ForEach-Object { $_.Line } | Set-Content -Encoding utf8 eventos-log.jsonl
```

**Loki:** hoy **no** llegan. El collector solo recibe OTLP y nadie recoge el stdout de los contenedores. Decidido
(R158): `01` T10 agrega la recolección de logs de contenedores hacia Loki. Los eventos seguirán sin `tenant_id`: se
cruzan por `userId` con la membresía de la organización.

## 6. SMTP de producción (se habilita en el despliegue, R157)

En local, el realm envía por Mailpit (`SV_SMTP_HOST=mailpit`, `SV_SMTP_PORT=1025`, sin TLS ni autenticación). El de
producción se configura en el despliegue (`01` T10), con el proveedor elegido:

- poner `SV_SMTP_HOST`, `SV_SMTP_PORT` y `SV_SMTP_FROM` en el `.env` del entorno;
- en `realm/sisventas.yaml` (`smtpServer`), pasar `starttls` o `ssl` y `auth` a `true` y agregar `user` y `password`
  como `$(env:SV_SMTP_USER)`/`$(env:SV_SMTP_PASSWORD)`, con esas variables en el `environment` de `kc-config`
  (`compose.identidad.yaml`);
- `task import`, y probar con *Realm settings* → *Email* → *Test connection* o con `task empresa:agregar`.

## 7. Equivalencias si ADR-002 pasara a Zitadel (design §9)

| Keycloak (hoy) | Zitadel |
|---|---|
| Realm `sisventas` | Instancia + proyecto `sisventas` |
| Organizations (`alias` = `tenant_id`) + claim `tenant` por *mappers* | Organization por empresa + metadata `tenant_id`; claim vía Action |
| Roles del cliente `sisventas-api` (grupos `rol-*` por organización) | Roles del proyecto + *grants* por organización |
| `keycloak-config-cli` (`realm/`) + paso FGAP (`realm-fgap/`) | *Provider* de Terraform de Zitadel |
| Admin API + permisos finos (FGAP v2) para `svc-*` | Management API con *service user* por organización |
| Importación de usuarios con contraseña temporal / `execute-actions-email` | Importación de usuarios con `passwordChangeRequired` |
| `task empresa:agregar` (este runbook §2) | Crear Organization + metadata `tenant_id` + *grant* `empresa-owner` al dueño |
| Rotación de claves por proveedor `rsa-generated` (§3) | Rotación de *web keys* de la instancia (activar la nueva tras el refresco de los verificadores) |
| `kc.sh bootstrap-admin` (§4) | Usuario IAM_OWNER inicial (`FirstInstance`) / *machine user* de recuperación |
| Eventos de login y admin (Admin API `/events`, `/admin-events`) | Eventos de auditoría (`/events/_search` de la Admin API) |

`authz` y `libs-go/auth` no cambian: validan cualquier IdP OIDC por discovery y JWKS. Solo cambian el claim `tenant` (el
contrato de design §2.1 se mantendría con una Action) y la configuración como código.
