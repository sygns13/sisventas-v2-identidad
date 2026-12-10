// (d) Carga: 20 logins por segundo durante DURACION (por defecto 2 min), flujo de navegador completo
// (GET /auth → POST formulario → canje del code con PKCE), usuarios carga01..20 (vendedores, sin MFA).
// Cada fallo se registra como "FALLA <estado>|<http>|<mensaje>" para agruparlo (… | grep FALLA | sort | uniq -c).
// Uso: docker compose run --rm k6 run /scripts/d-carga.js
import { check } from 'k6';
import { login, PASS } from './lib.js';

export const options = {
  scenarios: {
    logins: {
      executor: 'constant-arrival-rate',
      rate: Number(__ENV.RATE || 20), timeUnit: '1s',
      duration: __ENV.DURACION || '2m',
      preAllocatedVUs: 40, maxVUs: 200,
    },
  },
  thresholds: {
    checks: ['rate>0.99'],
    'http_req_duration{paso:password}': ['p(95)<1000'],
    dropped_iterations: ['count<10'],
  },
};

export default function () {
  const n = String(((__VU + __ITER) % 20) + 1).padStart(2, '0');
  const r = login(`carga${n}@a.test`, PASS);
  const ok = check(r, { 'login → token': (x) => x.estado === 'token' });
  if (!ok) {
    const body = (r.res && r.res.body) || '';
    const msg = (/kc-feedback-text[^>]*>([^<]+)/.exec(body) || /"error":"([^"]+)/.exec(body) || /<title>([^<]+)/.exec(body) || [null, ''])[1].trim().slice(0, 60);
    console.log(`FALLA ${r.estado}|${r.res && r.res.status}|${msg}`);
  }
}
