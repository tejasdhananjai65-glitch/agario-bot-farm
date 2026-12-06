'use strict';
/**
 * Read-only reachability probe for the Agar.io-mobile live host.
 *
 * Opens NO game session, sends no spawn, and completes no game handshake.
 * It only resolves DNS, opens a TCP connection, completes a TLS handshake and
 * attempts a WebSocket upgrade, so we know whether the host exists and what it
 * is before attempting anything else.
 *
 * Provenance: used to produce the results in
 * docs/agario-bot-farm.md §5.4.
 *
 * Usage:
 *   npm install ws
 *   node scripts/probe.js [host] [port]
 *
 * Defaults to the published live host on port 443. The host and port are
 * arguments so the same probe can be pointed at a raw game-server address.
 *
 * Note on what this probe does and does not prove: a successful TLS handshake
 * plus a refused WebSocket upgrade is the signature of a CDN / HTTP front end
 * standing in front of the game socket, not of a blocked network.
 */

const dns = require('dns').promises;
const https = require('https');
const net = require('net');
const WebSocket = require('ws');

const HOST = process.argv[2] || 'mobile-live-v26.agario.miniclippt.com';
const PORT = Number(process.argv[3] || 443);

(async () => {
  console.log(`=== DNS ${HOST} ===`);
  let addrs;
  try {
    addrs = await dns.resolve(HOST);
    console.log('  A records:', addrs.join(', '));
  } catch (e) {
    console.log('  FAILED:', e.code || e.message);
    process.exit(1);
  }

  console.log('\n=== TCP connect ===');
  await new Promise((resolve) => {
    const s = net.connect({ host: HOST, port: PORT }, () => {
      console.log('  connected', s.localAddress, '->', s.remoteAddress);
      s.end();
      resolve();
    });
    s.setTimeout(6000, () => { console.log('  TIMEOUT'); s.destroy(); resolve(); });
    s.on('error', (e) => { console.log('  ERROR', e.code); resolve(); });
  });

  console.log('\n=== TLS ===');
  await new Promise((resolve) => {
    const req = https.request(
      { host: HOST, port: PORT, path: '/', method: 'HEAD', timeout: 6000,
        rejectUnauthorized: false },
      (res) => { console.log('  HTTP', res.statusCode); resolve(); }
    );
    req.on('timeout', () => { console.log('  TIMEOUT'); req.destroy(); resolve(); });
    req.on('error', (e) => { console.log('  ERROR', e.code || e.message); resolve(); });
    req.end();
  });

  console.log('\n=== WebSocket upgrade (no game packets) ===');
  await new Promise((resolve) => {
    let ws;
    try {
      ws = new WebSocket(`wss://${HOST}`, {
        headers: {
          Origin: 'https://m.agar.io',
          'User-Agent': 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36',
        },
        perMessageDeflate: false,
        handshakeTimeout: 8000,
      });
    } catch (e) { console.log('  THROW', e.message); return resolve(); }

    ws.on('open', () => {
      console.log('  upgrade ACCEPTED — server speaks WebSocket');
      ws.close();
      resolve();
    });
    ws.on('unexpected-response', (_req, res) => {
      console.log('  upgrade REJECTED — HTTP', res.statusCode, res.headers['server'] || '');
      resolve();
    });
    ws.on('error', (e) => { console.log('  ERROR', e.message); resolve(); });
    setTimeout(() => { console.log('  no reply in 8s'); try { ws.close(); } catch {} resolve(); }, 8000);
  });
})();
