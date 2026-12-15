// Paso REST idempotente posterior a keycloak-config-cli (design §2, R49): permisos FGAP v2 de svc-organizacion.
// config-cli no puede aplicarlos (403 sobre admin-permissions, spike c).
// T3: verifica que el realm tenga los permisos finos v2 activos (adminPermissionsEnabled) y su cliente admin-permissions.
// T4: agrega los permisos de svc-organizacion (tipo completo sobre Users y Organizations; map-role solo sobre los roles
// de sisventas-api; R47), resolviendo los roles por nombre (los recursos usan UUIDs del servidor).
// Lo ejecuta `task identidad:import` (plataforma) con la imagen de k6: docker compose run --rm --no-deps kc-fgap
import http from 'k6/http';
import exec from 'k6/execution';

export const options = { iterations: 1, vus: 1 };

const KC = __ENV.KC_ADMIN_URL || 'http://keycloak:8080';
const R = `${KC}/admin/realms/sisventas`;

function adminToken() {
  const r = http.post(`${KC}/realms/master/protocol/openid-connect/token`, {
    grant_type: 'password', client_id: 'admin-cli',
    username: __ENV.SV_IDP_ADMIN_USER, password: __ENV.SV_IDP_ADMIN_PASSWORD,
  });
  if (r.status !== 200) exec.test.abort(`FGAP: token de admin ${r.status}`);
  return r.json('access_token');
}

export default function () {
  const h = { headers: { Authorization: `Bearer ${adminToken()}` } };
  const realm = http.get(R, h);
  if (realm.status !== 200) exec.test.abort(`FGAP: realm sisventas ${realm.status}`);
  if (realm.json('adminPermissionsEnabled') !== true) exec.test.abort('FGAP: adminPermissionsEnabled=false (¿se importó realm/?)');
  const cli = http.get(`${R}/clients?clientId=admin-permissions`, h).json();
  if (!Array.isArray(cli) || cli.length !== 1) exec.test.abort('FGAP: falta el cliente admin-permissions');
  // Permisos declarados: ninguno hasta T4 (svc-organizacion aún no existe).
  console.log('FGAP OK adminPermissionsEnabled=true permisos_aplicados=0 (svc-organizacion: T4)');
}
