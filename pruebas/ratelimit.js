// Rate limit de login en Traefik (design §3): sv-ratelimit-login (5/s por IP, ráfaga 10) en el endpoint de tokens
// y en /login-actions/*; el resto de auth.<dominio> con sv-ratelimit (100/s). Uso: task identidad:k6 -- ratelimit.js
import http from 'k6/http';
import { sleep } from 'k6';
import { opcionesBase, verificar, OIDC, REALM } from './lib.js';

export const options = opcionesBase;

function rafaga(req, n) {
  const rs = http.batch(Array.from({ length: n }, () => req));
  return { n429: rs.filter((r) => r.status === 429).length, otros: rs.filter((r) => r.status !== 429).length };
}

export default function () {
  sleep(3); // cubo lleno (pruebas anteriores desde la misma IP)
  const tok = rafaga(['POST', `${OIDC}/token`, { grant_type: 'client_credentials', client_id: 'no-existe' }], 30);
  verificar('ráfaga de 30 al endpoint de tokens → 429 por encima de la ráfaga', tok.n429 >= 15 && tok.otros >= 5,
    `(429=${tok.n429}, otros=${tok.otros})`);
  sleep(3);
  const disc = rafaga(['GET', `${REALM}/.well-known/openid-configuration`, null], 30);
  verificar('ráfaga de 30 al discovery → sin 429 (límite general)', disc.n429 === 0, `(429=${disc.n429})`);
  sleep(3); // deja el cubo lleno para lo que siga
}
