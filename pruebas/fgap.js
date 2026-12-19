// Cuenta de servicio svc-organizacion (02-identidad T4; design §2 y §10, R47; H-IDN-07). Requiere semilla.js y el paso
// realm-fgap/aplicar.js. Base: spike/k6/b-fgap.js (modo "todos") y a2-svc-grupos.js.
// Puede: ver/crear/editar usuarios, buscarlos por email y listar miembros (view-users/view-organizations, 03 T6), membresías, grupos rol-* de organización con roles de sisventas-api, reset de contraseña, ver el cliente sisventas-api y sus roles (03 T9).
// NO puede: asignar platform-admin ni roles de realm-management (a usuarios ni a grupos), leer los permisos FGAP.
// svc-migracion (T7, R147): además asigna platform-admin y lista usuarios/organizaciones; sin otra escalada.
// Otra cuenta de servicio (svc-facturacion) no usa la Admin API.
// Uso: task k6 -- fgap.js
import http from 'k6/http';
import {
  opcionesBase, verificar, ADMIN_R, TENANT_A, U, adminToken, hdr, idOrg, idUsuario, tokenServicio, nuevaPassword, location,
} from './lib.js';

export const options = opcionesBase;
const ok = (s) => s === 200 || s === 201 || s === 204;
const no = (s) => s === 403 || s === 404;

export default function () {
  const adm = adminToken();
  const A = hdr(adm);
  const get = (p) => http.get(`${ADMIN_R}${p}`, A).json();
  const api = get('/clients?clientId=sisventas-api')[0].id;
  const rm = get('/clients?clientId=realm-management')[0].id;
  const ap = get('/clients?clientId=admin-permissions')[0].id;
  const cajero = get(`/clients/${api}/roles/cajero`);
  const plat = get('/roles/platform-admin');
  const realmAdmin = get(`/clients/${rm}/roles/realm-admin`);
  const manageUsers = get(`/clients/${rm}/roles/manage-users`);
  const oa = idOrg(adm, TENANT_A);
  const vendA = idUsuario(adm, U.vendA);

  const tr = tokenServicio('svc-organizacion', __ENV.SV_IDP_CLIENT_ORGANIZACION_SECRET);
  if (!verificar('svc-organizacion: client_credentials → token', tr.status === 200, `(${tr.status})`)) return;
  const S = hdr(tr.json('access_token'));
  const s = (m, p, b) => http.request(m, `${ADMIN_R}${p}`, b === undefined ? null : JSON.stringify(b), S).status;

  const email = `prueba-fgap-${Date.now()}@prueba.test`;
  let nuevo = null;
  let grupo = null;
  try {
    // --- Permitido ---
    verificar('ver usuario', ok(s('GET', `/users/${vendA}`)));
    verificar('buscar usuarios', ok(s('GET', `/users?max=5`)));
    verificar('listar organizaciones y miembros', ok(s('GET', '/organizations')) && ok(s('GET', `/organizations/${oa}/members`)));
    // 03 T6 (R58, R205): view-users y view-organizations; sin ellos los listados filtrados por FGAP salen vacíos
    const be = http.get(`${ADMIN_R}/users?exact=true&email=${encodeURIComponent(U.vendA)}`, S);
    verificar('buscar usuario por email (R58)', be.status === 200 && be.json().length === 1, `(${be.status})`);
    const lm = http.get(`${ADMIN_R}/organizations/${oa}/members?max=1000`, S);
    verificar('listar miembros de la organización (no vacío)', lm.status === 200 && lm.json().some((m) => m.id === vendA), `(${lm.status})`);
    const cu = http.post(`${ADMIN_R}/users`, JSON.stringify({ username: email, email, firstName: 'Prueba', lastName: 'Fgap', enabled: true }), S);
    nuevo = cu.status === 201 ? location(cu).split('/').pop() : null;
    verificar('crear usuario', cu.status === 201, `(${cu.status})`);
    if (!nuevo) return;
    verificar('editar usuario', ok(s('PUT', `/users/${nuevo}`, { firstName: 'PruebaX', lastName: 'Fgap', email, attributes: { creado_por_op: ['op-1'] } })));
    verificar('reset de contraseña', ok(s('PUT', `/users/${nuevo}/reset-password`, { type: 'password', value: nuevaPassword(), temporary: true })));
    verificar('agregar miembro a la organización', ok(s('POST', `/organizations/${oa}/members`, nuevo)));
    const cg = s('POST', `/organizations/${oa}/groups`, { name: `prueba-fgap-${Date.now()}` });
    grupo = (get(`/organizations/${oa}/groups`).find((g) => g.name.startsWith('prueba-fgap-')) || {}).id;
    verificar('crear grupo de organización', cg === 201 && !!grupo, `(${cg})`);
    if (grupo) {
      verificar('asignar rol de sisventas-api al grupo', ok(s('POST', `/organizations/${oa}/groups/${grupo}/role-mappings/clients/${api}`, [cajero])));
      verificar('agregar/quitar miembro del grupo', ok(s('PUT', `/organizations/${oa}/groups/${grupo}/members/${nuevo}`)) &&
        ok(s('DELETE', `/organizations/${oa}/groups/${grupo}/members/${nuevo}`)));
    }
    verificar('asignar rol de sisventas-api al usuario', ok(s('POST', `/users/${nuevo}/role-mappings/clients/${api}`, [cajero])));
    // 03 T9 (orgctl): query-clients + perm-svc-cliente-api → ve sisventas-api y sus roles para los grupos rol-*; nada más
    const cApi = http.get(`${ADMIN_R}/clients?clientId=sisventas-api`, S);
    verificar('ver el cliente sisventas-api y sus roles (03 T9)', cApi.status === 200 && cApi.json().length === 1 &&
      ok(s('GET', `/clients/${api}/roles`)), `(${cApi.status})`);
    const cFac = http.get(`${ADMIN_R}/clients?clientId=svc-facturacion`, S);
    verificar('NO ve otros clientes', cFac.status === 403 || (cFac.status === 200 && cFac.json().length === 0), `(${cFac.status})`);
    verificar('NO lee el secreto de sisventas-api', no(s('GET', `/clients/${api}/client-secret`)));
    verificar('NO edita sisventas-api', no(s('PUT', `/clients/${api}`, { clientId: 'sisventas-api', description: 'Hack' })));

    // --- Escalada: denegado (R47, IDN-R4) ---
    verificar('NO asigna platform-admin a un usuario', no(s('POST', `/users/${nuevo}/role-mappings/realm`, [plat])));
    verificar('NO asigna realm-admin a un usuario', no(s('POST', `/users/${nuevo}/role-mappings/clients/${rm}`, [realmAdmin])));
    verificar('NO asigna manage-users (realm-management) a un usuario', no(s('POST', `/users/${nuevo}/role-mappings/clients/${rm}`, [manageUsers])));
    if (grupo) {
      verificar('NO asigna platform-admin a un grupo', no(s('POST', `/organizations/${oa}/groups/${grupo}/role-mappings/realm`, [plat])));
      verificar('NO asigna realm-admin a un grupo', no(s('POST', `/organizations/${oa}/groups/${grupo}/role-mappings/clients/${rm}`, [realmAdmin])));
    }
    verificar('NO lee los permisos FGAP', no(s('GET', `/clients/${ap}/authz/resource-server/permission`)));
    verificar('NO cambia la configuración del realm', no(s('PUT', '', { displayName: 'Hack' })));
    verificar('NO crea clientes', no(s('POST', '/clients', { clientId: `prueba-hack-${Date.now()}` })));
    const reales = get(`/users/${nuevo}/role-mappings`);
    verificar('el usuario no quedó con platform-admin ni roles de realm-management',
      !JSON.stringify(reales).includes('platform-admin') && !((reales.clientMappings || {})['realm-management']));

    // --- svc-migracion (02 T7, R147): lo mismo + platform-admin; lista usuarios y organizaciones (view-users,
    // view-organizations: sin ellos los listados filtrados por FGAP salen vacíos); solo ve el cliente sisventas-api ---
    const tm = tokenServicio('svc-migracion', __ENV.SV_IDP_CLIENT_MIGRACION_SECRET);
    if (verificar('svc-migracion: client_credentials → token', tm.status === 200, `(${tm.status})`)) {
      const M = hdr(tm.json('access_token'));
      const m = (met, p, b) => http.request(met, `${ADMIN_R}${p}`, b === undefined ? null : JSON.stringify(b), M);
      const lu = m('GET', `/users?exact=true&email=${encodeURIComponent(U.vendA)}`);
      verificar('mig: buscar usuario por email', lu.status === 200 && lu.json().length === 1, `(${lu.status})`);
      const lo = m('GET', `/organizations?q=ruc:20000000001`);
      verificar('mig: buscar organización por atributo', lo.status === 200 && lo.json().length === 1, `(${lo.status})`);
      const ca = m('GET', '/clients?clientId=sisventas-api');
      verificar('mig: ver el cliente sisventas-api y sus roles', ca.status === 200 && ca.json().length === 1 &&
        m('GET', `/clients/${api}/roles`).status === 200);
      const cf = m('GET', '/clients?clientId=svc-facturacion');
      verificar('mig: NO ve otros clientes', cf.status === 403 || (cf.status === 200 && cf.json().length === 0), `(${cf.status})`);
      verificar('mig: NO lee el secreto de sisventas-api', no(m('GET', `/clients/${api}/client-secret`).status));
      const disp = m('GET', `/users/${nuevo}/role-mappings/realm/available`);
      verificar('mig: entre los roles de realm solo puede asignar platform-admin',
        disp.status === 200 && JSON.stringify(disp.json().map((r) => r.name)) === '["platform-admin"]', `(${disp.status})`);
      verificar('mig: asigna y quita platform-admin', ok(m('POST', `/users/${nuevo}/role-mappings/realm`, [plat]).status) &&
        ok(m('DELETE', `/users/${nuevo}/role-mappings/realm`, [plat]).status));
      verificar('mig: NO asigna realm-admin a un usuario', no(m('POST', `/users/${nuevo}/role-mappings/clients/${rm}`, [realmAdmin]).status));
      verificar('mig: NO asigna manage-users a un usuario', no(m('POST', `/users/${nuevo}/role-mappings/clients/${rm}`, [manageUsers]).status));
      verificar('mig: NO lee los permisos FGAP', no(m('GET', `/clients/${ap}/authz/resource-server/permission`).status));
      verificar('mig: NO cambia la configuración del realm', no(m('PUT', '', { displayName: 'Hack' }).status));
      verificar('mig: NO crea clientes', no(m('POST', '/clients', { clientId: `prueba-hack-${Date.now()}` }).status));
    }

    // --- Otra cuenta de servicio sin permisos de administración ---
    const fac = tokenServicio('svc-facturacion', __ENV.SV_IDP_CLIENT_FACTURACION_SECRET);
    const sf = http.get(`${ADMIN_R}/users?max=1`, hdr(fac.json('access_token'))).status;
    verificar('svc-facturacion: Admin API → 401/403', sf === 401 || sf === 403, `(${sf})`);
  } finally {
    if (grupo) http.del(`${ADMIN_R}/organizations/${oa}/groups/${grupo}`, null, A);
    if (nuevo) http.del(`${ADMIN_R}/users/${nuevo}`, null, A);
  }
}
