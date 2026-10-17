// Forwards 127.0.0.1:<port> to <host>:<port>. On the self-hosted runners Docker is a sidecar
// daemon, so the stack's published port lives on host "docker"; the browser must still use
// http://localhost:8080, because issuer, redirect URIs and the portal require that loopback
// origin.
//
//   node scripts/forward.mjs docker 8080
import { connect, createServer } from 'node:net';

const [host, port = '8080'] = process.argv.slice(2);
if (!host) throw new Error('Usage: node scripts/forward.mjs <host> [port]');

createServer((client) => {
  const upstream = connect(Number(port), host);
  client.pipe(upstream).pipe(client);
  const close = () => {
    client.destroy();
    upstream.destroy();
  };
  client.on('error', close);
  upstream.on('error', close);
}).listen(Number(port), '127.0.0.1', () => {
  console.log(`Forwarding 127.0.0.1:${port} -> ${host}:${port}`);
});
