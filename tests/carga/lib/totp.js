// TOTP (RFC 6238: HMAC-SHA1, 6 dígitos, 30 s) para k6, igual que es.construk.authserver.util.Totp.
import crypto from 'k6/crypto';

const ALFABETO = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32(texto) {
  const salida = [];
  let bits = 0;
  let acumulado = 0;
  for (const c of texto.replace(/=+$/, '').toUpperCase()) {
    const valor = ALFABETO.indexOf(c);
    if (valor < 0) throw new Error('Secreto TOTP no válido');
    acumulado = (acumulado << 5) | valor;
    bits += 5;
    if (bits >= 8) {
      salida.push((acumulado >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(salida).buffer;
}

/** Código para el paso de 30 s indicado (por defecto, el actual). */
export function totp(secreto, paso = Math.floor(Date.now() / 1000 / 30)) {
  const contador = new Uint8Array(8);
  let resto = paso;
  for (let i = 7; i >= 0; i--) {
    contador[i] = resto & 255;
    resto = Math.floor(resto / 256);
  }
  const mac = new Uint8Array(crypto.hmac('sha1', base32(secreto), contador.buffer, 'binary'));
  const desplazamiento = mac[mac.length - 1] & 15;
  const codigo =
    (((mac[desplazamiento] & 127) << 24) |
      (mac[desplazamiento + 1] << 16) |
      (mac[desplazamiento + 2] << 8) |
      mac[desplazamiento + 3]) %
    1000000;
  return String(codigo).padStart(6, '0');
}
