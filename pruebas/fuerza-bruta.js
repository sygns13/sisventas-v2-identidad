// Bloqueo por intentos (H-IDN-06): 5 fallos → cuenta bloqueada temporalmente aunque la contraseña sea correcta.
// Usuario temporal; se borra al final. Uso: task identidad:k6 -- fuerza-bruta.js (plataforma)
import http from 'k6/http';
import { sleep } from 'k6';
import { opcionesBase, verificar, ADMIN_R, adminToken, hdr, crearUsuario, borrarUsuario, login, nuevaPassword, rnd } from './lib.js';

export const options = opcionesBase;

export default function () {
  const t = adminToken();
  const email = `prueba-fb-${rnd(4).toLowerCase().replace(/[^a-z0-9]/g, 'x')}@prueba.test`;
  const pass = nuevaPassword();
  const id = crearUsuario(t, email, pass);
  try {
    // Intentos separados > quickLoginCheckMilliSeconds (1 s): si no, KC bloquea antes por "login rápido"
    const estado = () => http.get(`${ADMIN_R}/attack-detection/brute-force/users/${id}`, hdr(t)).json();
    for (let i = 0; i < 4; i++) { login(email, `${pass}-mal`); sleep(1.5); }
    const bf4 = estado();
    verificar('4 fallos → aún no bloqueado', bf4.disabled === false && bf4.numFailures === 4, `(fallos=${bf4.numFailures})`);
    login(email, `${pass}-mal`);
    const bf = estado();
    verificar('5 fallos → usuario bloqueado temporalmente', bf.disabled === true && bf.numFailures >= 5,
      `(fallos=${bf.numFailures}, bloqueado=${bf.disabled})`);
    verificar('bloqueado: la contraseña correcta no da token', login(email, pass).estado !== 'token');
    const u = http.get(`${ADMIN_R}/users/${id}`, hdr(t)).json();
    verificar('bloqueo temporal, no permanente (usuario sigue habilitado)', u.enabled === true);
    http.del(`${ADMIN_R}/attack-detection/brute-force/users/${id}`, null, hdr(t));
    verificar('desbloqueado por admin → login correcto', login(email, pass).estado === 'token');
  } finally {
    borrarUsuario(t, id);
  }
}
