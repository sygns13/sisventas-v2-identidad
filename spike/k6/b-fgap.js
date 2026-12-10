// (b) Permisos finos de administración v2 (FGAP v2): ¿se puede limitar svc-organizacion a los miembros de SU organización?
// Setup (admin): política de cliente + permisos sobre el grupo interno de la org A, la org A y los roles de sisventas-api.
// Luego, con el token client_credentials de svc-organizacion, intenta operaciones sobre A (deben pasar) y sobre B (deben fallar).
// Idempotente: borra y recrea los permisos y el usuario de prueba nuevo-a.
// Uso: docker compose run --rm k6 run --quiet /scripts/b-fgap.js
import http from 'k6/http';
import { check } from 'k6';
import { adminToken, KC } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const R = `${KC}/admin/realms/sisventas`;
const A = '01938f00-0000-7000-8000-00000000e00a';
const B = '01938f00-0000-7000-8000-00000000e00b';
const MODO = __ENV.MODO || 'grupo-org'; // grupo-org | usuario (UUIDs de los miembros de A) | todos (tipo completo) | sin-permisos

function h(t) { return { headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' } }; }
const get = (t, p) => http.get(`${R}${p}`, h(t));
const one = (t, p) => get(t, p).json()[0];

export function setup() {
  const t = adminToken();
  const ap = one(t, '/clients?clientId=admin-permissions').id;
  const rs = `/clients/${ap}/authz/resource-server`;
  const svc = one(t, '/clients?clientId=svc-organizacion').id;
  const api = one(t, '/clients?clientId=sisventas-api').id;
  const orgs = get(t, '/organizations?max=100').json();
  const oa = orgs.find((o) => o.alias === A); const ob = orgs.find((o) => o.alias === B);
  // Grupo interno de la organización: la API no lo expone; se obtiene de la tabla org (ver RESULTADOS.md).
  const ga = __ENV.GRUPO_ORG_A;
  // Limpieza
  get(t, `${rs}/permission?max=100`).json().filter((p) => p.name.startsWith('perm-'))
    .forEach((p) => http.del(`${R}${rs}/permission/${p.id}`, null, h(t)));
  get(t, `${rs}/policy?max=100`).json().filter((p) => p.name === 'pol-svc-organizacion')
    .forEach((p) => http.del(`${R}${rs}/policy/${p.id}`, null, h(t)));
  get(t, '/users?exact=true&username=nuevo-a@a.test').json().forEach((u) => http.del(`${R}/users/${u.id}`, null, h(t)));
  // kc-admin-api: obligatorio para que una cuenta de servicio use la Admin REST API con FGAP v2
  const ks = get(t, '/client-scopes').json().find((s) => s.name === 'kc-admin-api').id;
  http.put(`${R}/clients/${svc}/default-client-scopes/${ks}`, null, h(t));
  const st = {};
  // Roles query-* de realm-management: dan acceso base a las búsquedas, no permiso de ver ni modificar (docs FGAP v2)
  const rm = one(t, '/clients?clientId=realm-management').id;
  const sa = get(t, `/clients/${svc}/service-account-user`).json().id;
  const q = get(t, `/clients/${rm}/roles`).json().filter((r) => ['query-users', 'query-groups', 'query-organizations'].includes(r.name));
  if (__ENV.SIN_QUERY) http.del(`${R}/users/${sa}/role-mappings/clients/${rm}`, JSON.stringify(q), h(t));
  else st.rolesQuery = http.post(`${R}/users/${sa}/role-mappings/clients/${rm}`, JSON.stringify(q), h(t)).status;
  if (MODO !== 'sin-permisos') {
    const pol = http.post(`${R}${rs}/policy/client`, JSON.stringify({ name: 'pol-svc-organizacion', clients: [svc], logic: 'POSITIVE' }), h(t)).json().id;
    const perm = (name, resourceType, resources, scopes) => http.post(`${R}${rs}/permission/scope`,
      JSON.stringify({ name, resourceType, resources, scopes, policies: [pol], decisionStrategy: 'UNANIMOUS' }), h(t)).status;
    if (MODO === 'grupo-org') {
      st.permGrupo = perm('perm-grupo-org-a', 'Groups', [ga], ['view', 'view-members', 'manage-members', 'manage-membership']);
      st.permOrg = perm('perm-org-a', 'Organizations', [oa.id], ['view', 'manage']);
    } else if (MODO === 'usuario') {
      const miembrosA = get(t, `/organizations/${oa.id}/members?max=100`).json().map((u) => u.id);
      st.permUsuarios = perm('perm-usuarios-a', 'Users', miembrosA, ['view', 'manage', 'map-roles', 'reset-password', 'manage-group-membership']);
      st.permOrg = perm('perm-org-a', 'Organizations', [oa.id], ['view', 'manage']);
    } else if (MODO === 'todos') {
      st.permUsuarios = perm('perm-usuarios-todos', 'Users', [], ['view', 'manage', 'map-roles', 'reset-password', 'manage-group-membership']);
      st.permOrg = perm('perm-orgs-todas', 'Organizations', [], ['view', 'manage']);
    }
    const roles = get(t, `/clients/${api}/roles`).json().map((r) => r.id);
    st.permRoles = perm('perm-roles-empresa', 'Roles', roles, ['map-role']);
  }
  const ids = {};
  for (const u of ['vend-a@a.test', 'vend-b@b.test', 'owner-a@a.test']) ids[u] = one(t, `/users?exact=true&username=${u}`).id;
  const roles = {};
  get(t, `/clients/${api}/roles`).json().forEach((r) => { roles[r.name] = r; });
  const plat = get(t, '/roles/platform-admin').json();
  const rm2 = one(t, '/clients?clientId=realm-management').id;
  const realmAdmin = get(t, `/clients/${rm2}/roles/realm-admin`).json();
  return { st, oa: oa.id, ob: ob.id, api, ids, roles, plat, rm: rm2, realmAdmin, ap, svcSecret: __ENV.SPIKE_SVC_SECRET };
}

export default function (d) {
  const tr = http.post(`${KC}/realms/sisventas/protocol/openid-connect/token`,
    { grant_type: 'client_credentials', client_id: 'svc-organizacion', client_secret: d.svcSecret });
  const t = tr.json('access_token');
  const s = (r) => r.status;
  const va = d.ids['vend-a@a.test']; const vb = d.ids['vend-b@b.test'];
  const o = { setup: d.st, token: tr.status };
  o.listarOrgs = (() => { const r = get(t, '/organizations'); return r.status === 200 ? `200 ${JSON.stringify(r.json().map((x) => x.alias.slice(-4)))}` : r.status; })();
  o.miembrosA = (() => { const r = get(t, `/organizations/${d.oa}/members`); return r.status === 200 ? `200 n=${r.json().length}` : r.status; })();
  o.miembrosB = (() => { const r = get(t, `/organizations/${d.ob}/members`); return r.status === 200 ? `200 n=${r.json().length}` : r.status; })();
  o.buscarUsuarios = (() => { const r = get(t, '/users?max=100'); return r.status === 200 ? `200 n=${r.json().length}` : r.status; })();
  o.verUsuarioA = s(get(t, `/users/${va}`));
  o.verUsuarioB = s(get(t, `/users/${vb}`));
  const ua = get(t, `/users/${va}`).json();
  o.editarUsuarioA = ua && ua.id ? s(http.put(`${R}/users/${va}`, JSON.stringify(Object.assign(ua, { firstName: 'VendedorX' })), h(t))) : 'n/a';
  o.editarUsuarioB = s(http.put(`${R}/users/${vb}`, JSON.stringify({ firstName: 'Hack' }), h(t)));
  o.resetPasswordA = s(http.put(`${R}/users/${va}/reset-password`, JSON.stringify({ type: 'password', value: __ENV.SPIKE_USER_PASSWORD, temporary: false }), h(t)));
  o.resetPasswordB = s(http.put(`${R}/users/${vb}/reset-password`, JSON.stringify({ type: 'password', value: 'Xx-123456789', temporary: true }), h(t)));
  o.credencialesA = s(get(t, `/users/${va}/credentials`)); // borrar OTP del usuario (H-IDN-09 restablecer 2FA) usa esta ruta
  o.credencialesB = s(get(t, `/users/${vb}/credentials`));
  o.asignarRolA = s(http.post(`${R}/users/${va}/role-mappings/clients/${d.api}`, JSON.stringify([d.roles.cajero]), h(t)));
  o.asignarRolB = s(http.post(`${R}/users/${vb}/role-mappings/clients/${d.api}`, JSON.stringify([d.roles.cajero]), h(t)));
  o.asignarPlatformAdminA = s(http.post(`${R}/users/${va}/role-mappings/realm`, JSON.stringify([d.plat]), h(t)));
  o.asignarRealmAdminA = s(http.post(`${R}/users/${va}/role-mappings/clients/${d.rm}`, JSON.stringify([d.realmAdmin]), h(t)));
  o.leerPermisosFGAP = s(get(t, `/clients/${d.ap}/authz/resource-server/permission`));
  // Alta de usuario nuevo + membresía en A
  const cu = http.post(`${R}/users`, JSON.stringify({ username: 'nuevo-a@a.test', email: 'nuevo-a@a.test', firstName: 'Nuevo', lastName: 'A', enabled: true }), h(t));
  o.crearUsuario = cu.status;
  const loc = cu.headers.Location || cu.headers.location;
  const nid = loc ? loc.split('/').pop() : null;
  o.agregarMiembroA = nid ? s(http.post(`${R}/organizations/${d.oa}/members`, JSON.stringify(nid), h(t))) : 'n/a';
  o.agregarMiembroB = nid ? s(http.post(`${R}/organizations/${d.ob}/members`, JSON.stringify(nid), h(t))) : 'n/a';
  o.verNuevoTrasMembresia = nid ? s(get(t, `/users/${nid}`)) : 'n/a';
  o.agregarVendA_aOrgB = s(http.post(`${R}/organizations/${d.ob}/members`, JSON.stringify(va), h(t)));
  o.quitarMiembroB_vendB = s(http.del(`${R}/organizations/${d.ob}/members/${vb}`, null, h(t)));
  o.editarOrgB = s(http.put(`${R}/organizations/${d.ob}`, JSON.stringify({ name: 'Hack', alias: B }), h(t)));
  o.crearOrg = s(http.post(`${R}/organizations`, JSON.stringify({ name: 'Nueva', alias: 'nueva-spike' }), h(t)));
  console.log(JSON.stringify(o, null, 1));
  const ok = (v) => v === 200 || v === 201 || v === 204;
  const no = (v) => v === 403 || v === 404;
  if (MODO !== 'sin-permisos') {
    check(o, {
      'A: ver/editar/reset/rol permitidos': (x) => ok(x.verUsuarioA) && ok(x.editarUsuarioA) && ok(x.resetPasswordA) && ok(x.asignarRolA),
      'B: ver/editar/reset/rol denegados': (x) => no(x.verUsuarioB) && no(x.editarUsuarioB) && no(x.resetPasswordB) && no(x.asignarRolB),
      'platform-admin y realm-admin no asignables; FGAP no legible': (x) => no(x.asignarPlatformAdminA) && no(x.asignarRealmAdminA) && no(x.leerPermisosFGAP),
      'membresía B denegada': (x) => no(x.agregarVendA_aOrgB) && no(x.quitarMiembroB_vendB) && (x.agregarMiembroB === 'n/a' || no(x.agregarMiembroB)),
      'org B no editable': (x) => no(x.editarOrgB),
    });
  }
}
