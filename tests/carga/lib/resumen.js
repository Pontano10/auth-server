// Resumen de k6: tabla legible en consola y JSON completo en $RESUMEN (si se indica).

const ms = (v) => (v === undefined ? '-' : v < 10 ? v.toFixed(1) : Math.round(v).toString());

function tabla(datos) {
  const filas = [];
  for (const [clave, metrica] of Object.entries(datos.metrics)) {
    const m = clave.match(/^http_req_duration\{name:([^,}]+),fase:medida\}$/);
    if (!m || !metrica.values || !metrica.values.count) continue;
    const v = metrica.values;
    const umbral = metrica.thresholds ? Object.values(metrica.thresholds).every((t) => t.ok) : true;
    filas.push([m[1], v.count, ms(v.med), ms(v['p(95)']), ms(v['p(99)']), ms(v.max), umbral ? 'ok' : 'SUPERA']);
  }
  filas.sort((a, b) => a[0].localeCompare(b[0]));
  const cab = ['paso', 'n', 'p50', 'p95', 'p99', 'máx', 'objetivo'];
  const anchos = cab.map((c, i) => Math.max(c.length, ...filas.map((f) => String(f[i]).length)));
  const linea = (f) => f.map((c, i) => String(c).padStart(i === 0 ? 0 : anchos[i]).padEnd(i === 0 ? anchos[i] : 0)).join('  ');
  const recorridos = Object.entries(datos.metrics)
    .filter(([k]) => k.startsWith('recorrido_ok{'))
    .map(([k, m]) => `  ${k.slice(23, -1).padEnd(16)} ${(m.values.rate * 100).toFixed(2)} % correctos`);
  const fallos = datos.metrics['http_req_failed{fase:medida}'];
  const limitados = datos.metrics.respuestas_429;
  return [
    '',
    'Latencias en ms (solo fase de medida):',
    linea(cab),
    ...filas.map(linea),
    '',
    'Recorridos:',
    ...recorridos,
    '',
    `Peticiones fallidas: ${fallos ? (fallos.values.rate * 100).toFixed(2) : '0'} %` +
      (limitados ? ` · respuestas 429: ${limitados.values.count}` : ''),
    '',
  ].join('\n');
}

export function handleSummary(datos) {
  const salida = { stdout: tabla(datos) };
  if (__ENV.RESUMEN) salida[__ENV.RESUMEN] = JSON.stringify(datos, null, 1);
  return salida;
}
