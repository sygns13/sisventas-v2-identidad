// (a2, R54) Roles POR EMPRESA: grupos de organización con roles de sisventas-api y sus miembros.
// config-cli 6.6.0 no importa grupos de organización (ignora organizations[].groups): se siembran por la Admin REST API.
// En producción los crea/gestiona el servicio Organización con svc-organizacion (ver k6/a2-svc-grupos.js).
// Idempotente. Uso: docker compose run --rm --no-deps k6 run --quiet /scripts/semilla-grupos.js
import http from 'k6/http';
import { check } from 'k6';
import { adminToken, KC } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const ADM = `${KC}/admin/realms/sisventas`;
const A = '01938f00-0000-7000-8000-00000000e00a';
const B = '01938f00-0000-7000-8000-00000000e00b';
// grupo "rol-<rol>" por cada rol de empresa usado; miembros por empresa
const SEMILLA = {
  [A]: { 'empresa-owner': ['owner-a@a.test'], 'empresa-admin': ['admin-a@a.test', 'multi@x.test'], vendedor: ['vend-a@a.test'] },
  [B]: { 'empresa-admin': ['admin-b@b.test'], vendedor: ['vend-b@b.test', 'multi@x.test'] },
};
const h = (t) => ({ headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' } });

export default function () {
  const t = adminToken();
  const orgs = http.get(`${ADM}/organizations?max=100`, h(t)).json();
  const api = http.get(`${ADM}/clients?clientId=sisventas-api`, h(t)).json()[0].id;
  const fallas = [];
  for (const alias of Object.keys(SEMILLA)) {
    const org = orgs.find((o) => o.alias === alias).id;
    for (const rol of Object.keys(SEMILLA[alias])) {
      const nombre = `rol-${rol}`;
      let g = http.get(`${ADM}/organizations/${org}/groups`, h(t)).json().find((x) => x.name === nombre);
      if (!g) {
        const c = http.post(`${ADM}/organizations/${org}/groups`, JSON.stringify({ name: nombre }), h(t));
        if (c.status !== 201) fallas.push(`${nombre}: crear ${c.status}`);
        g = http.get(`${ADM}/organizations/${org}/groups`, h(t)).json().find((x) => x.name === nombre);
      }
      const r = http.get(`${ADM}/clients/${api}/roles/${rol}`, h(t)).json();
      const m = http.post(`${ADM}/organizations/${org}/groups/${g.id}/role-mappings/clients/${api}`, JSON.stringify([{ id: r.id, name: r.name }]), h(t));
      if (m.status !== 204) fallas.push(`${nombre}: rol ${m.status}`);
      for (const u of SEMILLA[alias][rol]) {
        const uid = http.get(`${ADM}/users?exact=true&username=${encodeURIComponent(u)}`, h(t)).json()[0].id;
        const p = http.put(`${ADM}/organizations/${org}/groups/${g.id}/members/${uid}`, null, h(t));
        if (p.status !== 204 && p.status !== 409) fallas.push(`${nombre} ${u}: ${p.status}`); // 409 = ya es miembro
      }
    }
  }
  console.log(`SEMILLA grupos de organización: ${fallas.length === 0 ? 'ok' : fallas.join('; ')}`);
  check(fallas, { 'semilla de grupos sin fallas': (f) => f.length === 0 });
}
