// (a2, R54) svc-organizacion gestiona los roles por empresa con grupos de organización (FGAP v2, modo "todos" de b-fgap.js).
// Requiere haber corrido antes b-fgap.js con MODO=todos (deja los permisos). Uso:
//   docker compose run --rm --no-deps k6 run --quiet /scripts/a2-svc-grupos.js
import http from 'k6/http';
import { check } from 'k6';
import { adminToken, KC, REALM } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const ADM = `${KC}/admin/realms/sisventas`;
const A = '01938f00-0000-7000-8000-00000000e00a';
const B = '01938f00-0000-7000-8000-00000000e00b';
const h = (t) => ({ headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' } });
const uid = (t, u) => http.get(`${ADM}/users?exact=true&username=${encodeURIComponent(u)}`, h(t)).json()[0].id;

export default function () {
  const adm = adminToken();
  const t = http.post(`${REALM}/protocol/openid-connect/token`,
    { grant_type: 'client_credentials', client_id: 'svc-organizacion', client_secret: __ENV.SPIKE_SVC_SECRET }).json('access_token');
  const orgs = http.get(`${ADM}/organizations?max=100`, h(adm)).json();
  const oa = orgs.find((o) => o.alias === A).id;
  const ob = orgs.find((o) => o.alias === B).id;
  const api = http.get(`${ADM}/clients?clientId=sisventas-api`, h(adm)).json()[0].id;
  const rm = http.get(`${ADM}/clients?clientId=realm-management`, h(adm)).json()[0].id;
  const cajero = http.get(`${ADM}/clients/${api}/roles/cajero`, h(adm)).json();
  const plat = http.get(`${ADM}/roles/platform-admin`, h(adm)).json();
  const radm = http.get(`${ADM}/clients/${rm}/roles/realm-admin`, h(adm)).json();
  const vendA = uid(adm, 'vend-a@a.test');
  const vendB = uid(adm, 'vend-b@b.test');
  const o = {};
  const viejo = http.get(`${ADM}/organizations/${oa}/groups`, h(adm)).json().find((x) => x.name === 'rol-cajero');
  if (viejo) http.del(`${ADM}/organizations/${oa}/groups/${viejo.id}`, null, h(adm));
  o.crearGrupo = http.post(`${ADM}/organizations/${oa}/groups`, JSON.stringify({ name: 'rol-cajero' }), h(t)).status;
  o.listarGrupos = http.get(`${ADM}/organizations/${oa}/groups`, h(t)).status;
  const g = http.get(`${ADM}/organizations/${oa}/groups`, h(adm)).json().find((x) => x.name === 'rol-cajero').id;
  o.mapearRolEmpresa = http.post(`${ADM}/organizations/${oa}/groups/${g}/role-mappings/clients/${api}`, JSON.stringify([cajero]), h(t)).status;
  o.agregarMiembroDeA = http.put(`${ADM}/organizations/${oa}/groups/${g}/members/${vendA}`, null, h(t)).status;
  o.quitarMiembroDeA = http.del(`${ADM}/organizations/${oa}/groups/${g}/members/${vendA}`, null, h(t)).status;
  // Usuario de OTRA empresa (no miembro de A) en un grupo de A
  o.agregarNoMiembro = http.put(`${ADM}/organizations/${oa}/groups/${g}/members/${vendB}`, null, h(t)).status;
  o.miembrosTrasNoMiembro = http.get(`${ADM}/organizations/${oa}/groups/${g}/members`, h(adm)).json().map((u) => u.username);
  // Escalada: roles de realm o de realm-management en un grupo de organización
  o.escalada_platformAdmin = http.post(`${ADM}/organizations/${oa}/groups/${g}/role-mappings/realm`, JSON.stringify([plat]), h(t)).status;
  o.escalada_realmAdmin = http.post(`${ADM}/organizations/${oa}/groups/${g}/role-mappings/clients/${rm}`, JSON.stringify([radm]), h(t)).status;
  o.rolesDelGrupo = JSON.stringify(http.get(`${ADM}/organizations/${oa}/groups/${g}/role-mappings`, h(adm)).json())
    .replace(/"[0-9a-f-]{36}"/g, '"<id>"');
  // Organización B: FGAP no restringe por organización (b) → también puede (mitigación R47: validar en Organización)
  o.grupoEnOtraEmpresa = http.post(`${ADM}/organizations/${ob}/groups`, JSON.stringify({ name: 'svc-prueba' }), h(t)).status;
  const gb = (http.get(`${ADM}/organizations/${ob}/groups`, h(adm)).json().find((x) => x.name === 'svc-prueba') || {}).id;
  if (gb) http.del(`${ADM}/organizations/${ob}/groups/${gb}`, null, h(adm));
  http.del(`${ADM}/organizations/${oa}/groups/${g}`, null, h(adm));
  console.log(JSON.stringify(o, null, 1));
  check(o, {
    'svc crea grupo de org y le asigna rol de empresa': (x) => x.crearGrupo === 201 && x.mapearRolEmpresa === 204,
    'svc agrega/quita miembro del grupo': (x) => x.agregarMiembroDeA === 204 && x.quitarMiembroDeA === 204,
    'escalada: platform-admin / realm-admin en grupo → 403': (x) => x.escalada_platformAdmin === 403 && x.escalada_realmAdmin === 403,
  });
}
