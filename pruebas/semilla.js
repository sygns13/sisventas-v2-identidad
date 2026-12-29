// Semilla SINTÉTICA de pruebas (02-identidad T4): SOLO local y CI, nunca producción. Fuera de realm/ porque config-cli
// ignora los grupos de organización y el realm no lleva datos (en producción, organizaciones, grupos y usuarios los crea
// Organización, 03, o la migración, T7). Base: spike/k6/semilla-grupos.js.
// - Organizaciones A y B: alias = tenant_id (R46), name = razón social, atributos ruc y mfa_obligatorio_admins (informativo).
// - Grupos de organización rol-<rol> con su rol de sisventas-api (roles por empresa, R54).
// - Usuarios (dominio .test) con membresía y grupos; uno en ambas empresas; un platform-admin sin empresa.
//   admin-a lleva mfa_requerido=true (lo sincronizará Organización, R48).
// Las contraseñas NO se fijan aquí: cada prueba pone una al azar en su setup (lib.js prepararUsuario).
// Idempotente: crea lo que falta y corrige roles, membresías y atributos. Uso: task k6 -- semilla.js
import http from 'k6/http';
import { opcionesBase, verificar, ADMIN_R, adminToken, hdr, location, TENANT_A, TENANT_B, U } from './lib.js';

export const options = opcionesBase;

const ORGS = [
  { alias: TENANT_A, name: 'Empresa Prueba A S.A.C.', attributes: { ruc: ['20000000001'], mfa_obligatorio_admins: ['true'] } },
  { alias: TENANT_B, name: 'Empresa Prueba B S.A.C.', attributes: { ruc: ['20000000002'], mfa_obligatorio_admins: ['false'] } },
];
// email → { nombre, apellido, atributos, realm: [roles de realm], empresas: { tenant_id: [roles de sisventas-api] } }
const USUARIOS = {
  [U.vendA]: { firstName: 'Vendedor', lastName: 'A', empresas: { [TENANT_A]: ['vendedor'] } },
  [U.adminA]: { firstName: 'Admin', lastName: 'A', attributes: { mfa_requerido: ['true'] }, empresas: { [TENANT_A]: ['empresa-admin'] } },
  [U.duenoA]: { firstName: 'Dueño', lastName: 'A', empresas: { [TENANT_A]: ['empresa-owner'] } },
  [U.cajeroA]: { firstName: 'Cajero', lastName: 'A', empresas: { [TENANT_A]: ['cajero'] } },
  [U.reportesA]: { firstName: 'Reportes', lastName: 'A', empresas: { [TENANT_A]: ['reportes-lectura'] } },
  [U.adminB]: { firstName: 'Admin', lastName: 'B', empresas: { [TENANT_B]: ['empresa-admin'] } },
  [U.almacenB]: { firstName: 'Almacenero', lastName: 'B', empresas: { [TENANT_B]: ['almacenero'] } },
  [U.multi]: { firstName: 'Multi', lastName: 'Empresa', empresas: { [TENANT_A]: ['empresa-admin'], [TENANT_B]: ['vendedor'] } },
  [U.plataforma]: { firstName: 'Admin', lastName: 'Plataforma', realm: ['platform-admin'], empresas: {} },
};

const fallas = [];
function esperar(r, ok, que) {
  if (!ok.includes(r.status)) fallas.push(`${que}: ${r.status} ${(r.body || '').slice(0, 120)}`);
  return r;
}

export default function () {
  const t = adminToken();
  const H = hdr(t);
  const get = (p) => http.get(`${ADMIN_R}${p}`, H).json();
  const api = get('/clients?clientId=sisventas-api')[0].id;
  const rolesApi = {};
  get(`/clients/${api}/roles`).forEach((r) => { rolesApi[r.name] = r; });

  // --- Organizaciones ---
  const orgId = {};
  for (const o of ORGS) {
    let actual = get('/organizations?max=1000&briefRepresentation=false').find((x) => x.alias === o.alias);
    if (!actual) {
      esperar(http.post(`${ADMIN_R}/organizations`, JSON.stringify(Object.assign({ enabled: true }, o)), H), [201], `org ${o.name}`);
      actual = get('/organizations?max=1000&briefRepresentation=false').find((x) => x.alias === o.alias);
    } else if (actual.name !== o.name || JSON.stringify(actual.attributes || {}) !== JSON.stringify(o.attributes)) {
      esperar(http.put(`${ADMIN_R}/organizations/${actual.id}`, JSON.stringify(Object.assign(actual, o)), H), [204], `org ${o.name}`);
    }
    orgId[o.alias] = actual.id;
  }

  // --- Usuarios ---
  for (const email of Object.keys(USUARIOS)) {
    const d = USUARIOS[email];
    const repr = {
      username: email, email, firstName: d.firstName, lastName: d.lastName, enabled: true, emailVerified: true,
      attributes: d.attributes || {},
    };
    let u = get(`/users?exact=true&username=${encodeURIComponent(email)}`)[0];
    if (!u) {
      const r = esperar(http.post(`${ADMIN_R}/users`, JSON.stringify(repr), H), [201], `usuario ${email}`);
      u = { id: location(r).split('/').pop() };
    } else {
      esperar(http.put(`${ADMIN_R}/users/${u.id}`, JSON.stringify(repr), H), [204], `usuario ${email}`);
    }
    const realm = d.realm || [];
    if (realm.length) {
      const reps = realm.map((n) => get(`/roles/${n}`));
      esperar(http.post(`${ADMIN_R}/users/${u.id}/role-mappings/realm`, JSON.stringify(reps), H), [204], `${email} realm`);
    }
    d.id = u.id;
  }

  // --- Membresías y grupos rol-<rol> por empresa (R54) ---
  for (const o of ORGS) {
    const oid = orgId[o.alias];
    const miembros = get(`/organizations/${oid}/members?max=1000`).map((m) => m.id);
    const usados = {};
    for (const email of Object.keys(USUARIOS)) {
      const roles = USUARIOS[email].empresas[o.alias];
      if (!roles) continue;
      if (!miembros.includes(USUARIOS[email].id)) {
        esperar(http.post(`${ADMIN_R}/organizations/${oid}/members`, JSON.stringify(USUARIOS[email].id), H), [201], `miembro ${email}`);
      }
      roles.forEach((r) => { (usados[r] = usados[r] || []).push(USUARIOS[email].id); });
    }
    for (const rol of Object.keys(usados)) {
      const nombre = `rol-${rol}`;
      const buscar = () => get(`/organizations/${oid}/groups`).find((x) => x.name === nombre);
      let g = buscar();
      if (!g) {
        esperar(http.post(`${ADMIN_R}/organizations/${oid}/groups`, JSON.stringify({ name: nombre }), H), [201], `grupo ${nombre}`);
        g = buscar();
      }
      const base = `${ADMIN_R}/organizations/${oid}/groups/${g.id}`;
      esperar(http.post(`${base}/role-mappings/clients/${api}`, JSON.stringify([rolesApi[rol]]), H), [204], `${nombre} rol`);
      const actuales = http.get(`${base}/members?max=1000`, H).json().map((m) => m.id);
      for (const uid of usados[rol]) {
        if (!actuales.includes(uid)) esperar(http.put(`${base}/members/${uid}`, null, H), [204], `${nombre} miembro`);
      }
    }
  }
  verificar('semilla: organizaciones A y B, grupos rol-*, usuarios sintéticos', fallas.length === 0, fallas.join('; '));
}
