// Snapshot normalizado del realm (realm, exportación parcial con clientes, roles, grupos, flujos y componentes,
// perfil de usuario, ejecuciones del flujo de navegador, organizaciones y permisos FGAP v2 del paso REST) y su sha256. Se compara antes y después de una segunda
// importación de config-cli: iguales = idempotente (T3). Base: identidad/spike/k6/c-snapshot.js.
// Uso: task identidad:k6 -- snapshot.js (imprime "SNAPSHOT <hash> ..."); VOLCAR=1 imprime el JSON.
import http from 'k6/http';
import crypto from 'k6/crypto';
import { ADMIN_R, adminToken, hdr } from './lib.js';

export const options = { iterations: 1, vus: 1 };

// JSON canónico: claves ordenadas y arreglos ordenados por contenido (el orden de algunas listas no es estable)
function canon(v) {
  if (Array.isArray(v)) return v.map(canon).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  if (v && typeof v === 'object') { const o = {}; Object.keys(v).sort().forEach((k) => { o[k] = canon(v[k]); }); return o; }
  return v;
}

// Permisos FGAP v2 (paso realm-fgap/): políticas, permisos con sus recursos, scopes y políticas asociadas
function fgap(t) {
  const ap = http.get(`${ADMIN_R}/clients?clientId=admin-permissions`, hdr(t)).json()[0].id;
  const rs = `${ADMIN_R}/clients/${ap}/authz/resource-server`;
  const g = (p) => http.get(`${rs}${p}`, hdr(t)).json();
  return {
    politicas: g('/policy?max=1000&permission=false'),
    permisos: g('/permission?max=1000').map((p) => Object.assign(p, {
      recursos: g(`/policy/${p.id}/resources`), scopes: g(`/policy/${p.id}/scopes`), asociadas: g(`/policy/${p.id}/associatedPolicies`),
    })),
  };
}

export default function () {
  const t = adminToken();
  const partes = {
    fgap: fgap(t),
    realm: http.get(ADMIN_R, hdr(t)).json(),
    exportacion: http.post(`${ADMIN_R}/partial-export?exportClients=true&exportGroupsAndRoles=true`, null, hdr(t)).json(),
    perfil: http.get(`${ADMIN_R}/users/profile`, hdr(t)).json(),
    flujo: http.get(`${ADMIN_R}/authentication/flows/browser-sv/executions`, hdr(t)).json(),
    organizaciones: http.get(`${ADMIN_R}/organizations?briefRepresentation=false`, hdr(t)).json(),
  };
  const hx = (v) => crypto.sha256(JSON.stringify(canon(v)), 'hex').slice(0, 16);
  const detalle = Object.keys(partes).map((k) => `${k}=${hx(partes[k])}`).join(' ');
  console.log(`SNAPSHOT ${hx(partes)} ${detalle}`);
  if (__ENV.VOLCAR) console.log(`VOLCADO ${JSON.stringify(canon(partes))}`);
}
