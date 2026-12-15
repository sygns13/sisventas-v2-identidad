// Carga corta sobre /verify de authz (02-identidad T6): p99 < 5 ms con el JWKS en caché (IDN-NF4, H-IDN-02) y
// rotación de la clave de firma del IdP DURANTE la carga sin errores (H-IDN-02: acepta la clave nueva sin reiniciar).
// - carga: SV_CARGA_RPS (200) peticiones/s durante 75 s con tokens emitidos antes de rotar (clave vieja);
// - rotacion (a los 35 s, más que RefrescoMin = 30 s: la primera petición con el kid nuevo descarga el JWKS sin quedar
//   limitada aunque hubiera habido otro kid desconocido justo antes): agrega por Admin API una clave rsa-generated de
//   mayor prioridad (la vieja queda publicada), pide tokens nuevos (otro kid) y los verifica junto a los viejos.
// - teardown: borra la clave agregada (el realm queda como estaba; la importación no la conoce).
// Directo a http://authz:8080 dentro de la red (sin Traefik): mide authz, no el borde. Corre con K6_SUMMARY=compact
// (handleSummary imprime los percentiles). Lo corre scripts/pruebas-borde.ps1.
import http from 'k6/http';
import { check, sleep } from 'k6';
import exec from 'k6/execution';
import {
  KC_ADMIN, ADMIN_R, U, adminToken, hdr, prepararUsuario, login, tokenServicio, jwtHeader, verificar, location, rnd,
} from './lib.js';

const VERIFY = 'http://authz:8080/verify';
const RPS = Number(__ENV.SV_CARGA_RPS || 200);
const PREFIJO = 'prueba-rotacion-t6';
const SECRETO_CLIENTE = __ENV.SV_IDP_CLIENT_FACTURACION_SECRET;
const P99_MS = 5;

export const options = {
  scenarios: {
    carga: {
      executor: 'constant-arrival-rate', exec: 'carga', rate: RPS, timeUnit: '1s', duration: '75s',
      preAllocatedVUs: 20, maxVUs: 60,
    },
    rotacion: { executor: 'per-vu-iterations', exec: 'rotacion', vus: 1, iterations: 1, startTime: '35s', maxDuration: '60s' },
  },
  thresholds: {
    checks: ['rate==1'],
    'http_req_failed{scenario:carga}': ['rate==0'],
    [`http_req_duration{scenario:carga}`]: [`p(99)<${P99_MS}`],
    'http_req_failed{fase:clave_nueva}': ['rate==0'],
    'http_reqs{fase:clave_nueva}': ['count>100'],
    'http_reqs{scenario:carga}': ['count>0'],
  },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
  setupTimeout: '90s',
  teardownTimeout: '30s',
};

function borrarClavesDePrueba() {
  const t = adminToken();
  const cs = http.get(`${ADMIN_R}/components?type=org.keycloak.keys.KeyProvider`, hdr(t)).json() || [];
  cs.filter((c) => (c.name || '').startsWith(PREFIJO)).forEach((c) => http.del(`${ADMIN_R}/components/${c.id}`, null, hdr(t)));
  return cs.filter((c) => (c.name || '').startsWith(PREFIJO)).length;
}

function tokenUsuario(email) {
  const t = adminToken();
  const { pass } = prepararUsuario(t, email);
  const l = login(email, pass);
  if (l.estado !== 'token') throw new Error(`login ${email}: ${l.estado}`);
  return l.tokens.access_token;
}

function tokenSvc() {
  const r = tokenServicio('svc-facturacion', SECRETO_CLIENTE);
  if (r.status !== 200) throw new Error(`client_credentials: ${r.status}`);
  return r.json('access_token');
}

function verificarToken(tok, fase) {
  return http.get(VERIFY, { headers: { Authorization: `Bearer ${tok}` }, tags: { fase } });
}

export function setup() {
  const restos = borrarClavesDePrueba(); // de una corrida anterior interrumpida
  const tokens = [tokenUsuario(U.vendA), tokenSvc()];
  const kid = jwtHeader(tokens[0]).kid;
  tokens.forEach((t, i) => {
    const r = verificarToken(t, 'setup');
    if (r.status !== 200) throw new Error(`token ${i} rechazado antes de la carga: ${r.status} ${r.body}`);
  });
  console.log(`setup: ${tokens.length} tokens con kid ${kid}; claves de prueba previas borradas: ${restos}`);
  return { tokens, kid };
}

export function carga(data) {
  const tok = data.tokens[exec.scenario.iterationInTest % data.tokens.length];
  const r = verificarToken(tok, 'clave_vieja');
  check(r, { 'carga: 200 con la clave vieja': (x) => x.status === 200 });
}

export function rotacion(data) {
  const t = adminToken();
  const realmId = http.get(`${KC_ADMIN}/admin/realms/sisventas`, hdr(t)).json('id');
  const nombre = `${PREFIJO}-${rnd(4)}`;
  const cr = http.post(`${ADMIN_R}/components`, JSON.stringify({
    name: nombre, providerId: 'rsa-generated', providerType: 'org.keycloak.keys.KeyProvider', parentId: realmId,
    config: { priority: ['500'], enabled: ['true'], active: ['true'], algorithm: ['RS256'], keySize: ['2048'] },
  }), hdr(t));
  if (!verificar('rotación: clave RS256 nueva de mayor prioridad creada', cr.status === 201, `(${cr.status})`)) return;
  console.log(`rotación: componente ${location(cr).split('/').pop()} (${nombre})`);

  const nuevos = [tokenSvc(), tokenUsuario(U.vendA)];
  const kidNuevo = jwtHeader(nuevos[0]).kid;
  verificar('rotación: los tokens nuevos se firman con otro kid', kidNuevo !== data.kid && jwtHeader(nuevos[1]).kid === kidNuevo,
    `(${data.kid} → ${kidNuevo})`);
  const jwks = http.get(`${KC_ADMIN}/realms/sisventas/protocol/openid-connect/certs`).json('keys') || [];
  verificar('rotación: el JWKS publica la clave vieja y la nueva', [data.kid, kidNuevo].every((k) => jwks.some((x) => x.kid === k)));

  // Clave nueva y vieja mezcladas mientras sigue la carga (ninguna petición puede fallar)
  const fin = Date.now() + 25000;
  let n = 0;
  let fallas = 0;
  while (Date.now() < fin) {
    const r = verificarToken(nuevos[n % nuevos.length], 'clave_nueva');
    if (r.status !== 200) fallas++;
    check(r, { 'rotación: 200 con la clave nueva': (x) => x.status === 200 });
    if (n % 10 === 0) check(verificarToken(data.tokens[n % data.tokens.length], 'clave_vieja_tras_rotar'), {
      'rotación: 200 con la clave vieja tras rotar': (x) => x.status === 200,
    });
    n++;
    sleep(0.02);
  }
  verificar('rotación: tokens de la clave nueva aceptados sin reiniciar authz', fallas === 0, `(${n} peticiones, ${fallas} fallas)`);
}

export function teardown() {
  console.log(`teardown: claves de prueba borradas: ${borrarClavesDePrueba()}`);
}

export function handleSummary(data) {
  const m = (k) => (data.metrics[k] || {}).values || {};
  const ok = (k, umbral) => {
    const th = (data.metrics[k] || {}).thresholds || {};
    return th[umbral] ? th[umbral].ok : false;
  };
  const d = m('http_req_duration{scenario:carga}');
  const f = (x) => (x === undefined ? '?' : x.toFixed(2));
  const reqs = m('http_reqs{scenario:carga}').count;
  const lineas = [
    `${ok('http_req_duration{scenario:carga}', `p(99)<${P99_MS}`) ? '[OK]   ' : '[FALLA]'} /verify p99 < ${P99_MS} ms: ` +
      `p50 ${f(d.med)} ms, p95 ${f(d['p(95)'])} ms, p99 ${f(d['p(99)'])} ms, máx ${f(d.max)} ms (${RPS} req/s)`,
    `${ok('http_req_failed{scenario:carga}', 'rate==0') ? '[OK]   ' : '[FALLA]'} carga sin errores: ` +
      `${(m('http_req_failed{scenario:carga}').rate || 0) * 100}% fallidas de ${reqs || '?'} peticiones`,
    `${ok('http_req_failed{fase:clave_nueva}', 'rate==0') && ok('http_reqs{fase:clave_nueva}', 'count>100') ? '[OK]   ' : '[FALLA]'} ` +
      `rotación: ${m('http_reqs{fase:clave_nueva}').count || 0} verificaciones con la clave nueva, ` +
      `${(m('http_req_failed{fase:clave_nueva}').rate || 0) * 100}% fallidas`,
    `${ok('checks', 'rate==1') ? '[OK]   ' : '[FALLA]'} checks: ${m('checks').passes || 0} OK, ${m('checks').fails || 0} fallidos`,
  ];
  return { stdout: `${lineas.join('\n')}\n` };
}
