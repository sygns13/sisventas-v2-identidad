// Carga corta sobre /verify de authz (02-identidad T6): p99 < 5 ms con el JWKS en caché (IDN-NF4, H-IDN-02) y
// rotación de la clave de firma del IdP DURANTE la carga sin errores (H-IDN-02: acepta la clave nueva sin reiniciar).
// - carga: SV_CARGA_RPS (200) peticiones/s durante 110 s con tokens emitidos antes de rotar (clave vieja);
// - rotacion (empieza a los 35 s, más que RefrescoMin = 30 s desde las pruebas anteriores), dos fases (design §8, R145):
//   1. planificada: agrega por Admin API una clave rsa-generated PASIVA (publicada, no firma), fuerza un refresco
//      del JWKS en authz con un token de kid desconocido (hace de refresco periódico de SV_IDP_JWKS_REFRESCO) y la
//      activa en seguida. Los tokens nuevos deben pasar aunque la ventana de RefrescoMin está consumida: authz ya
//      tiene la clave. Es el caso que sin el paso pasivo daría 401 hasta 30 s (kid desconocido con refresco limitado).
//   2. emergencia (más de RefrescoMin después del refresco de la fase 1): agrega una clave ACTIVA de mayor prioridad
//      de una vez; el primer token con el kid nuevo hace que authz descargue el JWKS (kid desconocido) y pasa.
//   En las dos, tokens nuevos y viejos mezclados mientras sigue la carga; ninguna verificación legítima puede fallar.
// - teardown: borra las claves agregadas (el realm queda como estaba; la importación no las conoce).
// Directo a http://authz:8080 dentro de la red (sin Traefik): mide authz, no el borde. Corre con K6_SUMMARY=compact
// (handleSummary imprime los percentiles). Lo corre scripts/pruebas-borde.ps1.
import http from 'k6/http';
import { check, sleep } from 'k6';
import exec from 'k6/execution';
import {
  KC_ADMIN, ADMIN_R, U, adminToken, hdr, prepararUsuario, login, tokenServicio, jwtHeader, verificar, location, rnd,
  segmentoJWT,
} from './lib.js';

const VERIFY = 'http://authz:8080/verify';
const RPS = Number(__ENV.SV_CARGA_RPS || 200);
const PREFIJO = 'prueba-rotacion-t6';
const SECRETO_CLIENTE = __ENV.SV_IDP_CLIENT_FACTURACION_SECRET;
const P99_MS = 5;
const REFRESCO_MIN_S = 30; // SV_IDP_JWKS_REFRESCO_MIN de authz (valor por defecto de auth.Config)

export const options = {
  scenarios: {
    carga: {
      executor: 'constant-arrival-rate', exec: 'carga', rate: RPS, timeUnit: '1s', duration: '110s',
      preAllocatedVUs: 20, maxVUs: 60,
    },
    rotacion: { executor: 'per-vu-iterations', exec: 'rotacion', vus: 1, iterations: 1, startTime: '35s', maxDuration: '75s' },
  },
  thresholds: {
    checks: ['rate==1'],
    'http_req_failed{scenario:carga}': ['rate==0'],
    [`http_req_duration{scenario:carga}`]: [`p(99)<${P99_MS}`],
    'http_req_failed{fase:clave_planificada}': ['rate==0'],
    'http_reqs{fase:clave_planificada}': ['count>100'],
    'http_req_failed{fase:clave_nueva}': ['rate==0'],
    'http_reqs{fase:clave_nueva}': ['count>100'],
    'http_req_failed{fase:clave_vieja_tras_rotar}': ['rate==0'],
    'http_reqs{scenario:carga}': ['count>0'],
  },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
  setupTimeout: '90s',
  teardownTimeout: '30s',
};

function borrarClavesDePrueba() {
  const t = adminToken();
  const cs = http.get(`${ADMIN_R}/components?type=org.keycloak.keys.KeyProvider`, hdr(t)).json() || [];
  const nuestras = cs.filter((c) => (c.name || '').startsWith(PREFIJO));
  nuestras.forEach((c) => http.del(`${ADMIN_R}/components/${c.id}`, null, hdr(t)));
  return nuestras.length;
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

// Crea una clave RS256 rsa-generated; devuelve { id, kid } (kid según /keys del realm)
function crearClave(t, realmId, prioridad, activa) {
  const nombre = `${PREFIJO}-${rnd(4)}`;
  const cr = http.post(`${ADMIN_R}/components`, JSON.stringify({
    name: nombre, providerId: 'rsa-generated', providerType: 'org.keycloak.keys.KeyProvider', parentId: realmId,
    config: { priority: [String(prioridad)], enabled: ['true'], active: [String(activa)], algorithm: ['RS256'], keySize: ['2048'] },
  }), hdr(t));
  if (cr.status !== 201) return null;
  const id = location(cr).split('/').pop();
  const k = (http.get(`${ADMIN_R}/keys`, hdr(t)).json('keys') || []).find((x) => x.providerId === id);
  return { id, nombre, kid: k ? k.kid : null, estado: k ? k.status : null };
}

function jwksPublica(kids) {
  const jwks = http.get(`${KC_ADMIN}/realms/sisventas/protocol/openid-connect/certs`).json('keys') || [];
  return kids.every((k) => jwks.some((x) => x.kid === k));
}

// Tokens nuevos y viejos mezclados durante ms milisegundos; devuelve { n, fallas } de los nuevos
function mezclar(nuevos, viejos, fase, ms) {
  const fin = Date.now() + ms;
  let n = 0;
  let fallas = 0;
  while (Date.now() < fin) {
    const r = verificarToken(nuevos[n % nuevos.length], fase);
    if (r.status !== 200) fallas++;
    check(r, { [`rotación (${fase}): 200 con la clave nueva`]: (x) => x.status === 200 });
    if (n % 10 === 0) check(verificarToken(viejos[n % viejos.length], 'clave_vieja_tras_rotar'), {
      'rotación: 200 con la clave vieja tras rotar': (x) => x.status === 200,
    });
    n++;
    sleep(0.02);
  }
  return { n, fallas };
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
  let t = adminToken();
  const realmId = http.get(`${KC_ADMIN}/admin/realms/sisventas`, hdr(t)).json('id');

  // ------------------------------------------------ fase 1: planificada (pasiva → refresco → activa)
  const p = crearClave(t, realmId, 500, false);
  if (!verificar('rotación planificada: clave RS256 pasiva creada', !!p && !!p.kid && p.estado === 'PASSIVE',
    `(${p ? `${p.estado} ${p.kid}` : 'sin crear'})`)) return;
  console.log(`rotación planificada: componente ${p.id} (${p.nombre}), kid ${p.kid}`);
  verificar('rotación planificada: el JWKS publica la clave pasiva', jwksPublica([data.kid, p.kid]));

  // Refresco del JWKS en authz (lo que hace el refresco periódico): kid desconocido → descarga → 401
  const falso = `${segmentoJWT({ alg: 'RS256', typ: 'JWT', kid: `desconocido-${rnd(4)}` })}.${segmentoJWT({ sub: 'x' })}.${rnd(256)}`;
  const rf = http.get(VERIFY, {
    headers: { Authorization: `Bearer ${falso}` }, tags: { fase: 'forzar_refresco' }, responseCallback: http.expectedStatuses(401),
  });
  verificar('rotación planificada: kid desconocido → 401 (authz descargó el JWKS con la clave pasiva)', rf.status === 401, `(${rf.status})`);
  const refrescado = Date.now();

  // Activar en la ventana de RefrescoMin recién consumida: authz no puede volver a descargar, ya debe tenerla
  const comp = http.get(`${ADMIN_R}/components/${p.id}`, hdr(t)).json();
  comp.config.active = ['true'];
  const up = http.put(`${ADMIN_R}/components/${p.id}`, JSON.stringify(comp), hdr(t));
  if (!verificar('rotación planificada: clave activada', up.status === 204, `(${up.status})`)) return;
  const planif = [tokenSvc(), tokenUsuario(U.vendA)];
  verificar('rotación planificada: los tokens nuevos se firman con la clave activada',
    planif.every((x) => jwtHeader(x).kid === p.kid), `(${data.kid} → ${jwtHeader(planif[0]).kid})`);
  const seg = (Date.now() - refrescado) / 1000;
  verificar(`rotación planificada: tokens nuevos dentro de la ventana de RefrescoMin (${REFRESCO_MIN_S} s)`, seg < REFRESCO_MIN_S,
    `(${seg.toFixed(1)} s)`);
  const r1 = mezclar(planif, data.tokens, 'clave_planificada', 10000);
  verificar('rotación planificada: tokens de la clave activada aceptados sin descargar el JWKS',
    r1.fallas === 0, `(${r1.n} peticiones, ${r1.fallas} fallas)`);

  // ------------------------------------------------ fase 2: emergencia (activa de una vez, kid desconocido)
  const espera = REFRESCO_MIN_S + 2 - (Date.now() - refrescado) / 1000;
  if (espera > 0) sleep(espera);
  t = adminToken();
  const e = crearClave(t, realmId, 600, true);
  if (!verificar('rotación de emergencia: clave RS256 activa de mayor prioridad creada', !!e && !!e.kid && e.estado === 'ACTIVE',
    `(${e ? `${e.estado} ${e.kid}` : 'sin crear'})`)) return;
  console.log(`rotación de emergencia: componente ${e.id} (${e.nombre}), kid ${e.kid}`);
  const nuevos = [tokenSvc(), tokenUsuario(U.vendA)];
  verificar('rotación de emergencia: los tokens nuevos se firman con otro kid',
    nuevos.every((x) => jwtHeader(x).kid === e.kid), `(${p.kid} → ${jwtHeader(nuevos[0]).kid})`);
  verificar('rotación de emergencia: el JWKS publica las claves vieja, planificada y nueva', jwksPublica([data.kid, p.kid, e.kid]));
  const r2 = mezclar(nuevos, data.tokens.concat(planif), 'clave_nueva', 20000);
  verificar('rotación de emergencia: tokens de la clave nueva aceptados sin reiniciar authz',
    r2.fallas === 0, `(${r2.n} peticiones, ${r2.fallas} fallas)`);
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
  const fase = (nombre, etiqueta) => `${ok(`http_req_failed{fase:${nombre}}`, 'rate==0') && ok(`http_reqs{fase:${nombre}}`, 'count>100')
    ? '[OK]   ' : '[FALLA]'} ${etiqueta}: ${m(`http_reqs{fase:${nombre}}`).count || 0} verificaciones con la clave nueva, ` +
    `${(m(`http_req_failed{fase:${nombre}}`).rate || 0) * 100}% fallidas`;
  const lineas = [
    `${ok('http_req_duration{scenario:carga}', `p(99)<${P99_MS}`) ? '[OK]   ' : '[FALLA]'} /verify p99 < ${P99_MS} ms: ` +
      `p50 ${f(d.med)} ms, p95 ${f(d['p(95)'])} ms, p99 ${f(d['p(99)'])} ms, máx ${f(d.max)} ms (${RPS} req/s)`,
    `${ok('http_req_failed{scenario:carga}', 'rate==0') ? '[OK]   ' : '[FALLA]'} carga sin errores: ` +
      `${(m('http_req_failed{scenario:carga}').rate || 0) * 100}% fallidas de ${reqs || '?'} peticiones`,
    fase('clave_planificada', 'rotación planificada (pasiva → activa)'),
    fase('clave_nueva', 'rotación de emergencia (kid desconocido)'),
    `${ok('http_req_failed{fase:clave_vieja_tras_rotar}', 'rate==0') ? '[OK]   ' : '[FALLA]'} clave vieja tras rotar: ` +
      `${(m('http_req_failed{fase:clave_vieja_tras_rotar}').rate || 0) * 100}% fallidas`,
    `${ok('checks', 'rate==1') ? '[OK]   ' : '[FALLA]'} checks: ${m('checks').passes || 0} OK, ${m('checks').fails || 0} fallidos`,
  ];
  return { stdout: `${lineas.join('\n')}\n` };
}
