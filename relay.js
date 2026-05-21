#!/usr/bin/env node
/**
 * WebSocket Relay Server (port 13037)
 * Bridges SOCKS5 proxy servers and proxy clients.
 * 
 * FEATURES:
 * - Server-chosen IDs from proxy servers
 * - Access code / password authentication matching Supabase tokens table
 * - Token metering: 100MB = 1 token
 * - Usage tracking in MB (decimal precision), tokens deducted when usage >= 100
 * - Auto-termination when tokens = 0
 * - Periodic polling for newly created / refreshed access codes
 * - Periodic sync of pending usage to Supabase
 */

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');
const https = require('https');
const { URL } = require('url');
const dns = require('dns');

// ── Configuration ──
const PORT = parseInt(process.env.PORT, 10) || 13037;
const RELAY_PASSWORD = process.env.RELAY_PASSWORD || 'passwordexample';
const SUPABASE_URL = process.env.SUPABASE_URL || 'https://tqpfaranbkxpjqhhxetj.supabase.co';
const SUPABASE_SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InRxcGZhcmFuYmt4cGpxaGh4ZXRqIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3ODgxOTgyMCwiZXhwIjoyMDk0Mzk1ODIwfQ.w_-cRoX2dDktoFbcO3oe__vhDLjk_cabZTIc7Y4Jb1s';

// Token metering constants
const USAGE_SYNC_MS = 3000;                // Sync pending usage every 3s
const CACHE_REFRESH_MS = 30000;            // Reload full code cache every 30s
const POLL_DEPLETION_MS = 60000;           // Check for depleted codes every 60s
const MAX_RETRIES = 5;

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  transports: ['websocket', 'polling'],
  cors: { origin: '*', methods: ['GET', 'POST'] },
  pingInterval: 25000,
  pingTimeout: 20000,
});

app.set('trust proxy', 1);

// Health check endpoints
app.get('/', (req, res) => {
  res.json({ status: 'ok', servers: servers.size, clients: clients.size, streams: streams.size });
});
app.get('/health', (req, res) => res.status(200).send('OK'));

// ── Core data structures ──
const servers = new Map();
const clients = new Map();
const streams = new Map();
// accessCodes: Map<code, { tokens, usage, max_proxies, _pendingMB }>
const accessCodes = new Map();
const activeConns = new Map();
const streamTracker = new Map();
const serverProxies = new Map();

// ── Supabase connectivity ──
const parsedBase = new URL(SUPABASE_URL);
let supabaseResolvedIP = null;

function preResolveSupabase() {
  dns.resolve4(parsedBase.hostname, (err, addresses) => {
    if (!err && addresses && addresses.length > 0) {
      supabaseResolvedIP = addresses[0];
      console.log(`[dns] Pre-resolved ${parsedBase.hostname} -> ${supabaseResolvedIP}`);
    }
  });
}

const bgAgent = new https.Agent({
  keepAlive: true,
  keepAliveMsecs: 60000,
  maxSockets: 200,
  maxFreeSockets: 50,
  timeout: 30000,
  rejectUnauthorized: false,
  scheduling: 'lifo',
});

const supabaseHeaders = {
  'apikey': SUPABASE_SERVICE_KEY,
  'Authorization': `Bearer ${SUPABASE_SERVICE_KEY}`,
  'Content-Type': 'application/json',
};

function supabaseFetchAsync(path, options = {}) {
  const fullPath = path.startsWith('/') ? path : '/' + path;
  const reqOpts = {
    hostname: supabaseResolvedIP || parsedBase.hostname,
    port: parsedBase.port || 443,
    path: fullPath,
    method: options.method || 'GET',
    agent: bgAgent,
    headers: {
      ...supabaseHeaders,
      ...(options.method === 'PATCH' ? { 'Prefer': 'return=representation' } : {}),
      ...options.headers,
    },
    rejectUnauthorized: false,
    timeout: options.timeout || 20000,
  };
  if (supabaseResolvedIP) {
    reqOpts.headers['Host'] = parsedBase.hostname;
  }
  return new Promise((resolve) => {
    const req = https.request(reqOpts, (res) => {
      let body = '';
      res.on('data', chunk => body += chunk);
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, data: body ? JSON.parse(body) : null });
        } catch (e) {
          resolve({ status: res.statusCode, data: body });
        }
      });
    });
    req.on('error', (err) => resolve({ status: 0, data: null, error: err.message }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, data: null, error: 'timeout' }); });
    if (options.body) req.write(JSON.stringify(options.body));
    req.end();
  });
}

// ── Load ALL access codes from Supabase `tokens` table ──
async function loadAccessCodes() {
  const result = await supabaseFetchAsync('/rest/v1/tokens', { method: 'GET', timeout: 15000 });
  if (!result.data || !Array.isArray(result.data)) {
    if (result.status !== 0) console.error(`[!] Failed to load access codes (status=${result.status})`);
    return false;
  }
  let loaded = 0;
  for (const row of result.data) {
    const code = row.access_code;
    if (!code) continue;
    const tokens = parseFloat(row.tokens || '0');
    const usage = parseFloat(row.usage || '0');
    const max_proxies = parseInt(row.max_proxies || '0', 10);
    const existing = accessCodes.get(code);
    accessCodes.set(code, {
      tokens,
      usage,
      max_proxies,
      _pendingMB: existing ? (existing._pendingMB || 0) : 0,
    });
    loaded++;
  }
  if (loaded > 0) console.log(`[cache] Loaded ${loaded} access codes from Supabase`);
  return true;
}

// ── Refresh a single code from DB ──
async function refreshSingleCode(code) {
  try {
    const result = await supabaseFetchAsync(
      `/rest/v1/tokens?access_code=eq.${encodeURIComponent(code)}&select=*`,
      { method: 'GET', timeout: 8000 }
    );
    if (result.status === 200 && result.data && result.data.length > 0) {
      const row = result.data[0];
      const existing = accessCodes.get(code);
      const pending = existing ? (existing._pendingMB || 0) : 0;
      accessCodes.set(code, {
        tokens: parseFloat(row.tokens || '0'),
        usage: parseFloat(row.usage || '0'),
        max_proxies: parseInt(row.max_proxies || '0', 10),
        _pendingMB: pending,
      });
      if (parseFloat(row.tokens || '0') <= 0) {
        terminateCodeStreams(code);
      }
    }
  } catch (err) {}
}

// ── Token consumption core ──
// usage is in MB with decimal precision
// when usage >= 100, deduct floor(usage/100) from tokens, subtract that many*100 from usage
async function consumeTokens(code, bytesToAdd) {
  if (bytesToAdd <= 0) return true;

  const existing = accessCodes.get(code);
  if (!existing) return false;

  const mbToAdd = bytesToAdd / (1024 * 1024);
  existing._pendingMB = (existing._pendingMB || 0) + mbToAdd;

  if (existing._pendingMB < 0.01) return true;

  const accumulatedMB = existing._pendingMB;
  existing._pendingMB = 0;

  for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
    try {
      const readResult = await supabaseFetchAsync(
        `/rest/v1/tokens?access_code=eq.${encodeURIComponent(code)}&select=*`,
        { method: 'GET', timeout: 10000 }
      );

      if (readResult.status !== 200 || !readResult.data || readResult.data.length === 0) return false;

      const row = readResult.data[0];
      let dbTokens = parseFloat(row.tokens || '0');
      let dbUsage = parseFloat(row.usage || '0');

      if (dbTokens <= 0) {
        accessCodes.set(code, { tokens: 0, usage: dbUsage, max_proxies: existing.max_proxies || 0, _pendingMB: 0 });
        setImmediate(() => terminateCodeStreams(code));
        return false;
      }

      let newUsage = dbUsage + accumulatedMB;
      let tokensToDeduct = 0;

      if (newUsage >= 100) {
        tokensToDeduct = Math.floor(newUsage / 100);
        newUsage = newUsage - (tokensToDeduct * 100);
        if (newUsage < 0.0001) newUsage = 0;
      }

      let newTokens = dbTokens - tokensToDeduct;
      if (newTokens < 0) newTokens = 0;

      const updateResult = await supabaseFetchAsync(
        `/rest/v1/tokens?access_code=eq.${encodeURIComponent(code)}`,
        {
          method: 'PATCH',
          body: {
            usage: parseFloat(newUsage.toFixed(6)),
            tokens: parseFloat(newTokens.toFixed(6)),
          },
          timeout: 10000
        }
      );

      if (updateResult.status === 200 || updateResult.status === 204) {
        accessCodes.set(code, { tokens: newTokens, usage: newUsage, max_proxies: existing.max_proxies || 0, _pendingMB: 0 });

        if (tokensToDeduct > 0) {
          console.log(`[meter] Code "${code}": -${tokensToDeduct} token(s) (${accumulatedMB.toFixed(2)}MB), ${newTokens} tokens left`);
        }

        if (newTokens <= 0) {
          console.log(`[meter] Code "${code}": DEPLETED.`);
          setImmediate(() => terminateCodeStreams(code));
        }

        return true;
      }

      if (attempt < MAX_RETRIES - 1) {
        await sleep(150 * (attempt + 1) + Math.floor(Math.random() * 100));
      }

    } catch (err) {
      console.error(`[!] consumeTokens error for "${code}": ${err.message}`);
      if (attempt === MAX_RETRIES - 1) return false;
      await sleep(100 * (attempt + 1));
    }
  }

  return false;
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ── Terminate all streams for a depleted code ──
function terminateCodeStreams(code) {
  const streamIds = activeConns.get(code);
  if (!streamIds || streamIds.size === 0) return;
  console.log(`[meter] Terminating ${streamIds.size} stream(s) for depleted code "${code}"`);
  for (const streamId of streamIds) {
    const stream = streams.get(streamId);
    if (!stream) continue;
    const clientSocket = clients.get(stream.serverId);
    const serverSocket = servers.get(stream.serverId);
    if (clientSocket) clientSocket.emit('stream:close', { streamId, reason: 'tokens depleted' });
    if (serverSocket && serverSocket.id !== stream.clientSocketId) {
      serverSocket.emit('stream:close', { streamId, reason: 'tokens depleted' });
    }
    streams.delete(streamId);
    streamTracker.delete(streamId);
  }
  activeConns.delete(code);
}

// ── Sync pending usage to Supabase ──
let syncInProgress = false;

async function syncUsageToDB() {
  if (syncInProgress) return;
  syncInProgress = true;
  try {
    const codeBytes = new Map();
    for (const [sid, track] of streamTracker) {
      if (!track.code) continue;
      const total = track.pending_up + track.pending_down;
      if (total <= 0) continue;
      codeBytes.set(track.code, (codeBytes.get(track.code) || 0) + total);
      track.pending_up = 0;
      track.pending_down = 0;
    }
    if (codeBytes.size === 0) return;
    const promises = [];
    for (const [code, bytes] of codeBytes) {
      if (bytes > 0) promises.push(consumeTokens(code, bytes));
    }
    if (promises.length > 0) await Promise.all(promises);
  } catch (err) {
    console.error(`[!] syncUsageToDB error: ${err.message}`);
  } finally {
    syncInProgress = false;
  }
}

// ── Poll Supabase for codes active in our relay ──
async function pollActiveCodesForDepletion() {
  const activeCodeList = [...activeConns.keys()];
  if (activeCodeList.length === 0) return;
  for (const code of activeCodeList) {
    try {
      const result = await supabaseFetchAsync(
        `/rest/v1/tokens?access_code=eq.${encodeURIComponent(code)}&select=tokens`,
        { method: 'GET', timeout: 8000 }
      );
      if (result.status === 200 && result.data && result.data.length > 0) {
        const tokens = parseFloat(result.data[0].tokens || '0');
        if (tokens <= 0) {
          const existing = accessCodes.get(code);
          accessCodes.set(code, {
            tokens: 0,
            usage: existing ? existing.usage : 0,
            max_proxies: existing ? existing.max_proxies : 0,
            _pendingMB: 0,
          });
          console.log(`[poll] Code "${code}" is DEPLETED — terminating streams`);
          terminateCodeStreams(code);
        }
      }
    } catch (err) {}
  }
}

// ── Validate serverId format ──
function isValidServerId(id) {
  return typeof id === 'string' && id.length >= 3 && id.length <= 128 && /^[a-zA-Z0-9\.\-\_]+$/.test(id);
}

io.on('connection', (socket) => {
  // ── Proxy Server Registration ──
  socket.on('register:server', (data, callback) => {
    if (data.password !== RELAY_PASSWORD) {
      if (callback) callback({ success: false, error: 'Invalid relay password' });
      return socket.disconnect();
    }

    const serverId = data.serverId;
    if (!serverId || !isValidServerId(serverId)) {
      if (callback) callback({ success: false, error: `Invalid serverId format: "${serverId}". Use only alphanumeric, dots, hyphens, underscores.` });
      return socket.disconnect();
    }

    if (servers.has(serverId)) {
      const oldSocket = servers.get(serverId);
      if (oldSocket && oldSocket.connected) {
        console.log(`[!] Server ${serverId} reconnecting — disconnecting old instance`);
        oldSocket.emit('error', { message: 'Another instance registered with this ID' });
        oldSocket.disconnect();
      }
      for (const [sid, stream] of streams) {
        if (stream.serverId === serverId) {
          const cs = clients.get(serverId);
          if (cs) cs.emit('stream:close', { streamId: sid, reason: 'server reconnected' });
          streams.delete(sid);
          streamTracker.delete(sid);
        }
      }
    }

    servers.set(serverId, socket);
    socket.serverId = serverId;
    socket.role = 'server';
    console.log(`[+] Server registered: ${serverId}`);
    if (callback) callback({ success: true, serverId });
  });

  // ── Proxy Client Registration ──
  socket.on('register:client', (data, callback) => {
    console.log(`[+] register:client: serverId=${data.serverId}, accessCode=${data.accessCode}`);

    if (data.password !== RELAY_PASSWORD) {
      console.log(`[auth] REJECTED: wrong relay password`);
      if (callback) callback({ success: false, error: 'Invalid relay password' });
      return;
    }

    const serverId = data.serverId;
    if (!serverId || !servers.has(serverId)) {
      console.log(`[auth] REJECTED: server "${serverId}" not found`);
      if (callback) callback({ success: false, error: `Server "${serverId}" not found or not connected` });
      return;
    }

    const accessCode = data.accessCode;
    if (!accessCode || typeof accessCode !== 'string' || accessCode.length === 0) {
      console.log(`[auth] REJECTED: missing access code`);
      if (callback) callback({ success: false, error: 'Missing access code' });
      return;
    }

    let cached = accessCodes.get(accessCode);
    if (!cached) {
      supabaseFetchAsync(
        `/rest/v1/tokens?access_code=eq.${encodeURIComponent(accessCode)}&select=*`,
        { method: 'GET', timeout: 8000 }
      ).then(result => {
        if (result.status === 200 && result.data && result.data.length > 0) {
          const row = result.data[0];
          cached = {
            tokens: parseFloat(row.tokens || '0'),
            usage: parseFloat(row.usage || '0'),
            max_proxies: parseInt(row.max_proxies || '0', 10),
            _pendingMB: 0,
          };
          accessCodes.set(accessCode, cached);
          finishClientAuth(socket, data, callback, serverId, accessCode, cached);
        } else {
          console.log(`[auth] REJECTED: code "${accessCode}" not found in DB`);
          if (callback) callback({ success: false, error: `Access code "${accessCode}" not found` });
        }
      }).catch(err => {
        console.error(`[auth] DB lookup error: ${err.message}`);
        if (callback) callback({ success: false, error: 'DB lookup failed' });
      });
      return;
    }

    finishClientAuth(socket, data, callback, serverId, accessCode, cached);
  });

  function finishClientAuth(socket, data, callback, serverId, accessCode, cached) {
    if (cached.tokens <= 0) {
      console.log(`[auth] REJECTED: code "${accessCode}" has 0 tokens remaining`);
      if (callback) callback({ success: false, error: `Access code "${accessCode}" has 0 tokens remaining` });
      return;
    }

    if (!serverProxies.has(accessCode)) serverProxies.set(accessCode, new Set());
    const maxProxies = cached.max_proxies;
    const proxySet = serverProxies.get(accessCode);
    
    // maxProxies = 0 means no connections allowed
    // maxProxies = null/undefined means unlimited
    if (maxProxies !== null && maxProxies !== undefined && maxProxies <= 0) {
      console.log(`[auth] REJECTED: code "${accessCode}" has max_proxies=0 (disabled)`);
      if (callback) callback({ success: false, error: `Access code "${accessCode}" is disabled (max_proxies=0)` });
      return;
    }
    
    if (maxProxies > 0 && !proxySet.has(serverId) && proxySet.size >= maxProxies) {
      console.log(`[auth] REJECTED: code "${accessCode}" already using ${proxySet.size}/${maxProxies} proxies`);
      if (callback) callback({ success: false, error: `Access code "${accessCode}" already connected to ${proxySet.size} proxies (max: ${maxProxies})` });
      return;
    }

    proxySet.add(serverId);
    clients.set(serverId, socket);
    socket.serverId = serverId;
    socket.role = 'client';
    socket.accessCode = accessCode;

    console.log(`[+] Client registered: server=${serverId}, code=${accessCode}, tokens=${cached.tokens}, proxies=${proxySet.size}/${maxProxies || 'unlimited'}`);

    if (callback) callback({ success: true, serverId, tokens: cached.tokens });

    setImmediate(async () => {
      try {
        const result = await supabaseFetchAsync(
          `/rest/v1/tokens?access_code=eq.${encodeURIComponent(accessCode)}&select=*`,
          { method: 'GET', timeout: 8000 }
        );
        if (result.status === 200 && result.data && result.data.length > 0) {
          const row = result.data[0];
          const existing = accessCodes.get(accessCode);
          const pending = existing ? (existing._pendingMB || 0) : 0;
          accessCodes.set(accessCode, {
            tokens: parseFloat(row.tokens || '0'),
            usage: parseFloat(row.usage || '0'),
            max_proxies: parseInt(row.max_proxies || '0', 10),
            _pendingMB: pending,
          });
          if (parseFloat(row.tokens || '0') <= 0) terminateCodeStreams(accessCode);
        }
      } catch (err) {}
    });
  }

  // ── Client initiates a new stream ──
  socket.on('stream:new', (data) => {
    if (socket.role !== 'client') return;
    const streamId = data.streamId || crypto.randomUUID();
    const serverId = socket.serverId;
    const accessCode = socket.accessCode;

    const cached = accessCodes.get(accessCode);
    if (!cached || cached.tokens <= 0) {
      socket.emit('stream:error', { streamId, code: 0x02, reason: 'tokens depleted' });
      return;
    }

    const serverSocket = servers.get(serverId);
    if (!serverSocket || !serverSocket.connected) {
      socket.emit('stream:error', { streamId, code: 0x01 });
      return;
    }

    streams.set(streamId, {
      serverId,
      serverSocketId: serverSocket.id,
      clientSocketId: socket.id,
      code: accessCode,
    });

    streamTracker.set(streamId, {
      code: accessCode,
      pending_up: 0,
      pending_down: 0,
    });

    if (!activeConns.has(accessCode)) activeConns.set(accessCode, new Set());
    activeConns.get(accessCode).add(streamId);

    serverSocket.emit('stream:new', {
      streamId,
      targetAddress: data.targetAddress,
      targetPort: data.targetPort,
    });
  });

  // ── Server confirms connection to target established ──
  socket.on('stream:connected', (data) => {
    if (socket.role !== 'server') return;
    const stream = streams.get(data.streamId);
    if (!stream) return;
    const clientSocket = clients.get(stream.serverId);
    if (clientSocket) {
      clientSocket.emit('stream:connected', {
        streamId: data.streamId,
        address: data.address,
        port: data.port,
      });
    }
  });

  // ── Forward data (with metering) ──
  socket.on('stream:data', (data) => {
    const stream = streams.get(data.streamId);
    if (!stream) return;

    const track = streamTracker.get(data.streamId);
    if (track) {
      const cached = accessCodes.get(track.code);
      if (!cached || cached.tokens <= 0) {
        const clientSocket = clients.get(stream.serverId);
        const serverSocket = servers.get(stream.serverId);
        if (clientSocket) clientSocket.emit('stream:close', { streamId: data.streamId, reason: 'tokens depleted' });
        if (serverSocket) serverSocket.emit('stream:close', { streamId: data.streamId, reason: 'tokens depleted' });
        streams.delete(data.streamId);
        streamTracker.delete(data.streamId);
        const conns = activeConns.get(track.code);
        if (conns) { conns.delete(data.streamId); if (conns.size === 0) activeConns.delete(track.code); }
        return;
      }
    }

    const dataLen = data.data ? data.data.length : 0;

    if (socket.role === 'client') {
      const serverSocket = servers.get(stream.serverId);
      if (serverSocket) {
        serverSocket.emit('stream:data', { streamId: data.streamId, data: data.data });
        if (track) track.pending_up += dataLen;
      }
    } else if (socket.role === 'server') {
      const clientSocket = clients.get(stream.serverId);
      if (clientSocket) {
        clientSocket.emit('stream:data', { streamId: data.streamId, data: data.data });
        if (track) track.pending_down += dataLen;
      }
    }
  });

  // ── Stream error ──
  socket.on('stream:error', (data) => {
    const stream = streams.get(data.streamId);
    if (!stream) return;

    if (socket.role === 'server') {
      const clientSocket = clients.get(stream.serverId);
      if (clientSocket) clientSocket.emit('stream:error', { streamId: data.streamId, code: data.code });
    } else if (socket.role === 'client') {
      const serverSocket = servers.get(stream.serverId);
      if (serverSocket) serverSocket.emit('stream:error', { streamId: data.streamId, code: data.code });
    }

    const track = streamTracker.get(data.streamId);
    if (track) {
      const conns = activeConns.get(track.code);
      if (conns) { conns.delete(data.streamId); if (conns.size === 0) activeConns.delete(track.code); }
    }
    streams.delete(data.streamId);
    streamTracker.delete(data.streamId);
  });

  // ── Stream close ──
  socket.on('stream:close', (data) => {
    const stream = streams.get(data.streamId);
    if (!stream) return;

    if (socket.role === 'client') {
      const serverSocket = servers.get(stream.serverId);
      if (serverSocket) serverSocket.emit('stream:close', { streamId: data.streamId });
    } else if (socket.role === 'server') {
      const clientSocket = clients.get(stream.serverId);
      if (clientSocket) clientSocket.emit('stream:close', { streamId: data.streamId });
    }

    const track = streamTracker.get(data.streamId);
    if (track) {
      const conns = activeConns.get(track.code);
      if (conns) { conns.delete(data.streamId); if (conns.size === 0) activeConns.delete(track.code); }
    }
    streams.delete(data.streamId);
    streamTracker.delete(data.streamId);
  });

  // ── Handle disconnect ──
  socket.on('disconnect', () => {
    if (socket.role === 'server') {
      console.log(`[-] Server disconnected: ${socket.serverId}`);
      for (const [sid, stream] of streams) {
        if (stream.serverId === socket.serverId) {
          const cs = clients.get(stream.serverId);
          if (cs) cs.emit('stream:close', { streamId: sid, reason: 'server disconnected' });
          const track = streamTracker.get(sid);
          if (track) {
            const conns = activeConns.get(track.code);
            if (conns) { conns.delete(sid); if (conns.size === 0) activeConns.delete(track.code); }
          }
          streams.delete(sid);
          streamTracker.delete(sid);
        }
      }
      servers.delete(socket.serverId);
    }

    if (socket.role === 'client') {
      console.log(`[-] Client disconnected for server: ${socket.serverId}`);
      for (const [sid, stream] of streams) {
        if (stream.serverId === socket.serverId) {
          const ss = servers.get(stream.serverId);
          if (ss) ss.emit('stream:close', { streamId: sid, reason: 'client disconnected' });
          const track = streamTracker.get(sid);
          if (track) {
            const conns = activeConns.get(track.code);
            if (conns) { conns.delete(sid); if (conns.size === 0) activeConns.delete(track.code); }
          }
          streams.delete(sid);
          streamTracker.delete(sid);
        }
      }
      clients.delete(socket.serverId);
      if (socket.accessCode) {
        const proxySet = serverProxies.get(socket.accessCode);
        if (proxySet) { proxySet.delete(socket.serverId); if (proxySet.size === 0) serverProxies.delete(socket.accessCode); }
      }
    }
  });
});

// ── Start server ──
server.listen(PORT, '0.0.0.0', () => {
  console.log(`[*] Relay listening on 0.0.0.0:${PORT}`);
  console.log(`[*] Relay password: ${RELAY_PASSWORD}`);
});

// ── Initialize and start periodic tasks ──
async function init() {
  preResolveSupabase();
  console.log('[*] Loading access codes from Supabase...');
  await loadAccessCodes();
  console.log(`[*] 1 token = 100 MB | sync every ${USAGE_SYNC_MS / 1000}s | cache refresh every ${CACHE_REFRESH_MS / 1000}s`);

  setInterval(() => {
    syncUsageToDB().catch(err => console.error(`[!] Fast sync error: ${err.message}`));
  }, USAGE_SYNC_MS);

  setInterval(() => {
    loadAccessCodes().catch(err => console.error(`[!] Cache refresh error: ${err.message}`));
  }, CACHE_REFRESH_MS);

  setInterval(() => {
    pollActiveCodesForDepletion().catch(err => console.error(`[!] Poll error: ${err.message}`));
  }, POLL_DEPLETION_MS);

  console.log('[*] Relay initialization complete');
}

init().catch(err => {
  console.error(`[!] Init error: ${err.message}`);
});

function shutdown(signal) {
  console.log(`\n[!] ${signal} received, flushing usage data...`);
  syncUsageToDB().finally(() => {
    console.log('[*] Final usage sync complete. Exiting.');
    bgAgent.destroy();
    process.exit(0);
  });
  setTimeout(() => {
    console.error('[!] Forced exit after timeout.');
    bgAgent.destroy();
    process.exit(1);
  }, 10000);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('uncaughtException', (err) => { console.error(`[!] Uncaught exception: ${err.message}`); });
process.on('unhandledRejection', (reason) => { console.error(`[!] Unhandled rejection: ${reason}`); });