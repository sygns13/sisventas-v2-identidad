// Paso REST idempotente posterior a keycloak-config-cli (design §2, R49): permisos FGAP v2 de svc-organizacion.
// config-cli no puede aplicarlos (403 sobre admin-permissions, spike c).
// Estado deseado (R47; base: spike b-fgap.js modo "todos" y a2-svc-grupos.js):
//   - política de cliente pol-svc-organizacion (cliente svc-organizacion);
//   - Users de tipo completo: view, manage, map-roles, reset-password, manage-group-membership;
//   - Organizations de tipo completo: view, manage (incluye grupos rol-* de la organización y sus miembros);
//   - Roles: map-role SOLO sobre los roles de sisventas-api (resueltos por nombre: los recursos usan UUIDs del servidor).
//   Sin escalada: no puede asignar platform-admin ni roles de realm-management, ni leer estos permisos.
// Idempotente: crea lo que falta, corrige lo que difiere y borra los perm-svc-org-* que ya no se declaran; si todo coincide,
// no escribe nada. KC 26.8 no restringe por organización: Organización (03) valida el tenant antes de cada llamada (R47).
// Lo ejecuta `task identidad:import` (plataforma) con la imagen de k6: docker compose run --rm --no-deps kc-fgap
import http from 'k6/http';
import exec from 'k6/execution';

export const options = { iterations: 1, vus: 1 };

const KC = __ENV.KC_ADMIN_URL || 'http://keycloak:8080';
const R = `${KC}/admin/realms/sisventas`;
const POLITICA = 'pol-svc-organizacion';
const PREFIJO = 'perm-svc-org-';

function adminToken() {
  const r = http.post(`${KC}/realms/master/protocol/openid-connect/token`, {
    grant_type: 'password', client_id: 'admin-cli',
    username: __ENV.SV_IDP_ADMIN_USER, password: __ENV.SV_IDP_ADMIN_PASSWORD,
  });
  if (r.status !== 200) exec.test.abort(`FGAP: token de admin ${r.status}`);
  return r.json('access_token');
}

let H;
function get(p) {
  const r = http.get(`${R}${p}`, H);
  if (r.status !== 200) exec.test.abort(`FGAP: GET ${p} ${r.status}`);
  return r.json();
}
function uno(p, que) {
  const l = get(p);
  if (!Array.isArray(l) || l.length !== 1) exec.test.abort(`FGAP: falta ${que}`);
  return l[0];
}
function escribir(metodo, p, cuerpo, esperados) {
  const r = http.request(metodo, `${R}${p}`, cuerpo === null ? null : JSON.stringify(cuerpo), H);
  if (!esperados.includes(r.status)) exec.test.abort(`FGAP: ${metodo} ${p} ${r.status} ${r.body}`);
  return r;
}
const ordenado = (a) => [...a].sort().join(',');

export default function () {
  H = { headers: { Authorization: `Bearer ${adminToken()}`, 'Content-Type': 'application/json' } };
  const realm = get('');
  if (realm.adminPermissionsEnabled !== true) exec.test.abort('FGAP: adminPermissionsEnabled=false (¿se importó realm/?)');
  const ap = uno('/clients?clientId=admin-permissions', 'el cliente admin-permissions').id;
  const svc = uno('/clients?clientId=svc-organizacion', 'el cliente svc-organizacion (¿se importó realm/?)').id;
  const api = uno('/clients?clientId=sisventas-api', 'el cliente sisventas-api').id;
  const rs = `/clients/${ap}/authz/resource-server`;
  const cambios = [];

  // --- Política de cliente ---
  let pol = get(`${rs}/policy?name=${POLITICA}&exact=true`).find((p) => p.name === POLITICA);
  if (pol) {
    const actual = get(`${rs}/policy/client/${pol.id}`);
    if (JSON.stringify(actual.clients || []) !== JSON.stringify([svc]) || actual.logic !== 'POSITIVE') {
      escribir('PUT', `${rs}/policy/client/${pol.id}`, { id: pol.id, name: POLITICA, clients: [svc], logic: 'POSITIVE' }, [201, 204]);
      cambios.push(`${POLITICA}:actualizada`);
    }
  } else {
    pol = escribir('POST', `${rs}/policy/client`, { name: POLITICA, clients: [svc], logic: 'POSITIVE' }, [201]).json();
    cambios.push(`${POLITICA}:creada`);
  }

  // --- Permisos deseados ---
  const rolesApi = get(`/clients/${api}/roles`).map((r) => r.id);
  if (rolesApi.length !== 6) exec.test.abort(`FGAP: sisventas-api debe tener 6 roles (tiene ${rolesApi.length})`);
  const deseados = [
    { name: `${PREFIJO}usuarios`, resourceType: 'Users', resources: [],
      scopes: ['view', 'manage', 'map-roles', 'reset-password', 'manage-group-membership'] },
    { name: `${PREFIJO}organizaciones`, resourceType: 'Organizations', resources: [], scopes: ['view', 'manage'] },
    { name: `${PREFIJO}roles-empresa`, resourceType: 'Roles', resources: rolesApi, scopes: ['map-role'] },
  ];

  const existentes = get(`${rs}/permission?max=1000`).filter((p) => p.name.startsWith(PREFIJO));
  for (const d of deseados) {
    const cuerpo = {
      name: d.name, type: 'scope', logic: 'POSITIVE', decisionStrategy: 'UNANIMOUS',
      resourceType: d.resourceType, resources: d.resources, scopes: d.scopes, policies: [pol.id],
    };
    const e = existentes.find((p) => p.name === d.name);
    if (!e) {
      escribir('POST', `${rs}/permission/scope`, cuerpo, [201]);
      cambios.push(`${d.name}:creado`);
      continue;
    }
    // Estado actual: recursos (UUIDs o vacío = tipo completo), scopes y políticas asociadas
    const actual = get(`${rs}/permission/scope/${e.id}`);
    const recursos = get(`${rs}/policy/${e.id}/resources`).map((x) => x.name)
      .filter((n) => n !== d.resourceType); // el recurso "tipo completo" se llama como el tipo
    const scopes = get(`${rs}/policy/${e.id}/scopes`).map((x) => x.name);
    const politicas = get(`${rs}/policy/${e.id}/associatedPolicies`).map((x) => x.id);
    const igual = actual.resourceType === d.resourceType && actual.decisionStrategy === 'UNANIMOUS' &&
      ordenado(recursos) === ordenado(d.resources) && ordenado(scopes) === ordenado(d.scopes) &&
      ordenado(politicas) === ordenado([pol.id]);
    if (!igual) {
      escribir('PUT', `${rs}/permission/scope/${e.id}`, Object.assign({ id: e.id }, cuerpo), [201, 204]);
      cambios.push(`${d.name}:actualizado`);
    }
  }
  for (const e of existentes) {
    if (!deseados.some((d) => d.name === e.name)) {
      escribir('DELETE', `${rs}/permission/${e.id}`, null, [204]);
      cambios.push(`${e.name}:borrado`);
    }
  }
  console.log(`FGAP OK permisos=${deseados.length} cambios=${cambios.length ? cambios.join(' ') : 'ninguno'}`);
}
