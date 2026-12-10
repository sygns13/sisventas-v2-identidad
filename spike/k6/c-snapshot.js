// (c) Snapshot normalizado del realm (partial-export + usuarios con atributos y roles + organizaciones y miembros)
// y su sha256. Se compara antes y después de una segunda importación de config-cli: iguales = idempotente.
// Uso: docker compose run --rm k6 run --quiet /scripts/c-snapshot.js
import http from 'k6/http';
import crypto from 'k6/crypto';
import { adminToken, KC } from './lib.js';

export const options = { iterations: 1, vus: 1 };
const R = `${KC}/admin/realms/sisventas`;

function h(t) { return { headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' } }; }
// JSON canónico: claves ordenadas y arreglos ordenados por su contenido (el orden de algunas listas de la
// exportación no es estable entre lecturas; el orden real de los flujos va en el campo priority)
function canon(v) {
  if (Array.isArray(v)) return v.map(canon).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  if (v && typeof v === 'object') { const o = {}; Object.keys(v).sort().forEach((k) => { o[k] = canon(v[k]); }); return o; }
  return v;
}

export default function () {
  const t = adminToken();
  if (__ENV.CLIENTES) {
    const c = http.get(`${R}/clients`, h(t)).json().map((x) => x.clientId).filter((x) => x.startsWith('sisventas') || x.startsWith('svc-'));
    console.log(`CLIENTES ${c.sort().join(',') || '(ninguno)'}`);
    return;
  }
  const realm = http.post(`${R}/partial-export?exportClients=true&exportGroupsAndRoles=true`, null, h(t)).json();
  const users = http.get(`${R}/users?max=1000&briefRepresentation=false`, h(t)).json()
    .map((u) => {
      const rm = http.get(`${R}/users/${u.id}/role-mappings`, h(t)).json();
      const cred = http.get(`${R}/users/${u.id}/credentials`, h(t)).json().map((c) => ({ id: c.id, type: c.type, createdDate: c.createdDate }));
      delete u.access;
      return { u, rm, cred };
    }).sort((a, b) => a.u.username.localeCompare(b.u.username));
  const orgs = http.get(`${R}/organizations?max=100&briefRepresentation=false`, h(t)).json()
    .map((o) => ({ o, m: http.get(`${R}/organizations/${o.id}/members?max=1000`, h(t)).json().map((x) => x.username).sort() }))
    .sort((a, b) => a.o.alias.localeCompare(b.o.alias));
  const snap = JSON.stringify(canon({ realm, users, orgs }));
  const hx = (v) => crypto.sha256(JSON.stringify(canon(v)), 'hex').slice(0, 12);
  // config-cli reescribe las contraseñas de los usuarios declarados en cada corrida: cambia solo credential.createdDate
  const usersSinFecha = users.map((x) => Object.assign({}, x, { cred: x.cred.map((c) => ({ id: c.id, type: c.type })) }));
  console.log(`SNAPSHOT total=${crypto.sha256(snap, 'hex').slice(0, 12)} realm=${hx(realm)} orgs=${hx(orgs)} usuarios=${hx(users)} ` +
    `usuarios_sin_fecha_cred=${hx(usersSinFecha)} n_usuarios=${users.length} n_orgs=${orgs.length}`);
  if (__ENV.VOLCAR) console.log(`VOLCADO ${snap}`);
}
