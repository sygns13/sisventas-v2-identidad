// Pruebas del borde (02-identidad T6; design §3-§4; H-IDN-02, H-IDN-03; ADR-019):
// (1) sin token o con un token falso → 401 en el borde (authz, ForwardAuth), sin llegar al servicio;
// (2) con token válido llegan las cabeceras X-* de authz al servicio (eco) y reemplazan las que mande el cliente;
// (3) /graphql con ForwardAuth y /graphql/ws sin él;
// (4) defensa en profundidad: ping directo por la red interna (sin Traefik) con un token falso → 401;
// (5) ping por Traefik con tokens reales: RLS entre empresas y platform-admin/servicio → 403.
// Requiere: identidad con authz (task up), semilla.js, ping (task servicio:up SVC=ping en plataforma) y el eco
// (task identidad:eco:up). Lo corre scripts/pruebas-borde.ps1. No imprime tokens.
import http from 'k6/http';
import { sleep } from 'k6';
import {
  APP, TENANT_A, TENANT_B, U, adminToken, prepararUsuario, login, tokenServicio, jwtPayload, jwtHeader, verificar,
  opcionesBase, rnd, segmentoJWT, firmarHS256,
} from './lib.js';

export const options = opcionesBase;

const ECO = `${APP}/api/eco/cabeceras`;
const PING = `${APP}/api/ping/pings`;
const PING_DIRECTO = 'http://ping:8080/api/ping/pings';
const AUTHZ = 'http://authz:8080';
const ID_PETICION = '0193a1c0-0000-7000-8000-000000e2e006';
const SECRETO_CLIENTE = __ENV.SV_IDP_CLIENT_FACTURACION_SECRET;

const bearer = (t) => ({ Authorization: `Bearer ${t}` });
const tipo = (r) => r.headers['Content-Type'] || '';
const esProblema = (r) => tipo(r).startsWith('application/problem+json');
const wwwAuth = (r) => r.headers['Www-Authenticate'] || '';
// El eco (traefik/whoami) responde texto plano con la petición que recibió: "Hostname: …" y las cabeceras
const llegoAlEco = (r) => (r.body || '').includes('Hostname: eco') || (r.body || '').includes('Name: eco');

// Cabeceras que recibió el eco: { 'X-User-Id': ['…'], … } (Go las canoniza)
function cabecerasEco(r) {
  const m = {};
  (r.body || '').split(/\r?\n/).forEach((l) => {
    const x = /^([A-Za-z0-9-]+): (.*)$/.exec(l);
    if (x) (m[x[1]] = m[x[1]] || []).push(x[2]);
  });
  return m;
}

function rechazo401(nombre, r) {
  return verificar(`${nombre} → 401 RFC 9457 + WWW-Authenticate Bearer`,
    r.status === 401 && esProblema(r) && wwwAuth(r).startsWith('Bearer'), `(${r.status} ${tipo(r)})`);
}

// Tokens FALSOS a partir de un token real (mismas claims): ninguno debe pasar ni en el borde ni en el servicio
function falsos(real) {
  const h = jwtHeader(real);
  const p = jwtPayload(real);
  const [h64, , f64] = real.split('.');
  const ajeno = Object.assign({}, p, { tenant: { [TENANT_B]: p.tenant[TENANT_A] } });
  return {
    basura: 'no-es-un-jwt',
    'alg none': `${segmentoJWT({ alg: 'none', typ: 'JWT' })}.${segmentoJWT(p)}.`,
    'HS256 con secreto (falsificación estilo legado)': firmarHS256({ alg: 'HS256', typ: 'JWT', kid: h.kid }, p, rnd(32)),
    'payload alterado (tenant B) con la firma original': `${h64}.${segmentoJWT(ajeno)}.${f64}`,
    'kid desconocido': `${segmentoJWT({ alg: 'RS256', typ: 'JWT', kid: `desconocido-${rnd(4)}` })}.${segmentoJWT(p)}.${rnd(256)}`,
  };
}

export default function () {
  const t = adminToken();

  // El eco recién levantado tarda un momento en aparecer en Traefik (404 hasta entonces)
  let r;
  for (let i = 0; i < 30; i++) {
    r = http.get(ECO);
    if (r.status !== 404) break;
    sleep(0.5);
  }

  // ---------------------------------------------------------------- (1) sin token
  rechazo401('borde: GET /api/eco sin token', r);
  verificar('borde: sin token el servicio no recibe la petición', !llegoAlEco(r));
  rechazo401('borde: POST /api/ping/pings sin token', http.post(PING, '{"mensaje":"x"}', { headers: { 'Content-Type': 'application/json' } }));
  rechazo401('borde: Authorization que no es Bearer', http.get(ECO, { headers: { Authorization: 'Basic dXN1YXJpbzpjbGF2ZQ==' } }));
  rechazo401('authz directo: /verify sin token', http.get(`${AUTHZ}/verify`));
  verificar('authz: /health/ready 200 (JWKS cargado)', http.get(`${AUTHZ}/health/ready`).status === 200);

  // ---------------------------------------------------------------- (3) GraphQL
  rechazo401('borde: POST /graphql sin token', http.post(`${APP}/graphql`, '{"query":"{__typename}"}', { headers: { 'Content-Type': 'application/json' } }));
  // Solo POST: una consulta por GET va en la URL, fuera de los 64 KB (13 T3, R536)
  const get = http.get(`${APP}/graphql?query=%7B__typename%7D`);
  verificar('borde: GET /graphql no llega al router', get.status === 404, `(${get.status})`);
  const ws = http.get(`${APP}/graphql/ws`);
  // Va sin ForwardAuth, así que solo admite el handshake WebSocket: sin Upgrade no hay ruta (13 T3; el resto del
  // WebSocket lo prueba la e2e de graphql-router)
  verificar('borde: /graphql/ws sin Upgrade no llega al router', ws.status === 404, `(${ws.status})`);

  // ---------------------------------------------------------------- tokens reales
  const vendA = prepararUsuario(t, U.vendA);
  const la = login(U.vendA, vendA.pass);
  const adminB = prepararUsuario(t, U.adminB);
  const lb = login(U.adminB, adminB.pass);
  const plat = prepararUsuario(t, U.plataforma, { sinOtp: true });
  const lp = login(U.plataforma, plat.pass, { configurarOtp: true });
  const rs = tokenServicio('svc-facturacion', SECRETO_CLIENTE);
  if (!verificar('tokens reales: vendedor A, admin B, platform-admin y svc-facturacion',
    la.estado === 'token' && lb.estado === 'token' && lp.estado === 'token' && rs.status === 200)) return;
  const tokA = la.tokens.access_token;
  const tokB = lb.tokens.access_token;
  const tokP = lp.tokens.access_token;
  const tokS = rs.json('access_token');
  const subA = jwtPayload(tokA).sub;

  // ---------------------------------------------------------------- (1b) tokens falsos en el borde
  const f = falsos(tokA);
  Object.keys(f).forEach((k) => {
    const x = http.get(ECO, { headers: bearer(f[k]) });
    rechazo401(`borde: token falso (${k})`, x);
    if (llegoAlEco(x)) verificar(`borde: token falso (${k}) llegó al servicio`, false);
  });

  // ---------------------------------------------------------------- (2) cabeceras X-* hacia el servicio
  r = http.get(ECO, {
    headers: Object.assign(bearer(tokA), {
      // Lo que mande el cliente se reemplaza por lo de authz (authResponseHeaders)
      'X-User-Id': 'atacante', 'X-Tenant-Id': TENANT_B, 'X-Roles': 'empresa-owner', 'X-Request-Id': ID_PETICION,
    }),
  });
  let c = cabecerasEco(r);
  verificar('borde: con token válido llega al servicio (200)', r.status === 200 && llegoAlEco(r), `(${r.status})`);
  verificar('borde: X-User-Id = sub del token (no el del cliente)', JSON.stringify(c['X-User-Id']) === JSON.stringify([subA]));
  verificar('borde: X-Tenant-Id = empresa del token (no la del cliente)', JSON.stringify(c['X-Tenant-Id']) === JSON.stringify([TENANT_A]), `(${c['X-Tenant-Id']})`);
  verificar('borde: X-Roles = roles del token en esa empresa', JSON.stringify(c['X-Roles']) === JSON.stringify(['vendedor']), `(${c['X-Roles']})`);
  verificar('borde: X-Request-Id válido del cliente se conserva', JSON.stringify(c['X-Request-Id']) === JSON.stringify([ID_PETICION]));

  r = http.get(ECO, { headers: bearer(tokA) });
  c = cabecerasEco(r);
  verificar('borde: sin X-Request-Id, authz genera uno (UUID)',
    r.status === 200 && (c['X-Request-Id'] || []).length === 1 && /^[0-9a-f-]{36}$/.test(c['X-Request-Id'][0]));

  r = http.get(ECO, { headers: Object.assign(bearer(tokS), { 'X-Tenant-Id': TENANT_B, 'X-Roles': 'empresa-owner' }) });
  c = cabecerasEco(r);
  verificar('borde: cuenta de servicio pasa; sin X-Tenant-Id ni X-Roles (los del cliente se borran)',
    r.status === 200 && !c['X-Tenant-Id'] && !c['X-Roles'] && JSON.stringify(c['X-User-Id']) === JSON.stringify([jwtPayload(tokS).sub]),
    `(${r.status} tenant=${c['X-Tenant-Id']} roles=${c['X-Roles']})`);

  // Alias (X_Tenant_Id, X.Tenant.Id): CGI/PHP/NGINX los leen como X-Tenant-Id. websecure los borra (R141)
  r = http.get(ECO, { headers: Object.assign(bearer(tokS), { 'X_Tenant_Id': TENANT_B, 'X.Tenant.Id': TENANT_B, 'X_Roles': 'empresa-owner' }) });
  const alias = (r.body || '').split(/\r?\n/).filter((l) => /^x[_.](tenant[_.]id|roles):/i.test(l));
  verificar('borde: cabeceras alias del cliente (X_Tenant_Id, X.Tenant.Id, X_Roles) no llegan al servicio',
    r.status === 200 && alias.length === 0, `(${r.status} ${alias.join(' | ')})`);

  r = http.get(ECO, { headers: Object.assign(bearer(tokP), { 'X-Tenant-Id': TENANT_A }) });
  c = cabecerasEco(r);
  verificar('borde: platform-admin pasa el borde; sin X-Tenant-Id, X-Roles = platform-admin',
    r.status === 200 && !c['X-Tenant-Id'] && JSON.stringify(c['X-Roles']) === JSON.stringify(['platform-admin']), `(${r.status})`);

  // ---------------------------------------------------------------- (5) ping por Traefik con tokens reales
  const post = http.post(PING, JSON.stringify({ mensaje: 'borde T6' }), {
    headers: Object.assign(bearer(tokA), { 'Content-Type': 'application/json', 'Idempotency-Key': rnd(16) }),
  });
  const id = post.status === 201 ? post.json('pingId') : null;
  verificar('ping por Traefik: POST con token de A → 201', !!id, `(${post.status})`);
  if (!id) return;
  verificar('ping por Traefik: GET con token de A → 200', http.get(`${PING}/${id}`, { headers: bearer(tokA) }).status === 200);
  verificar('ping por Traefik: GET con token de B → 404 (RLS)', http.get(`${PING}/${id}`, { headers: bearer(tokB) }).status === 404);
  verificar('ping por Traefik: GET con token de B + X-Tenant-Id de A → 404 (IDN-R2)',
    http.get(`${PING}/${id}`, { headers: Object.assign(bearer(tokB), { 'X-Tenant-Id': TENANT_A }) }).status === 404);
  verificar('ping por Traefik: platform-admin → 403', http.get(`${PING}/${id}`, { headers: bearer(tokP) }).status === 403);
  verificar('ping por Traefik: cuenta de servicio sin tenant → 403', http.get(`${PING}/${id}`, { headers: bearer(tokS) }).status === 403);

  // ---------------------------------------------------------------- (4) ping directo (sin Traefik)
  rechazo401('ping directo: sin token', http.get(`${PING_DIRECTO}/${id}`));
  rechazo401('ping directo: X-Tenant-Id sin token (ya no hay tenant por cabecera)',
    http.get(`${PING_DIRECTO}/${id}`, { headers: { 'X-Tenant-Id': TENANT_A } }));
  Object.keys(f).forEach((k) => {
    rechazo401(`ping directo: token falso (${k})`, http.get(`${PING_DIRECTO}/${id}`, { headers: bearer(f[k]) }));
  });
  verificar('ping directo: token real de A → 200 (la defensa no bloquea lo legítimo)',
    http.get(`${PING_DIRECTO}/${id}`, { headers: bearer(tokA) }).status === 200);
  verificar('ping directo: token real de B → 404 (RLS)', http.get(`${PING_DIRECTO}/${id}`, { headers: bearer(tokB) }).status === 404);
}
