const express = require('express');
const fetch = require('node-fetch');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

const LOG_FILE = path.join(__dirname, 'logs.json');
const BLOCK_FILE = path.join(__dirname, 'blocked.json');

function readJSON(filePath, defaultValue) {
  try {
    if (!fs.existsSync(filePath)) return defaultValue;
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw || 'null') || defaultValue;
  } catch (e) {
    return defaultValue;
  }
}

function writeJSON(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

let logs = readJSON(LOG_FILE, []);
let blocked = readJSON(BLOCK_FILE, []);

function normalizeIp(ip) {
  if (!ip) return ip;
  // strip IPv6 prefix
  if (ip.startsWith('::ffff:')) ip = ip.replace('::ffff:', '');
  // if multiple in header
  if (ip.includes(',')) ip = ip.split(',')[0].trim();
  return ip;
}

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  const ip = forwarded ? forwarded.split(',')[0].trim() : (req.socket.remoteAddress || req.ip);
  return normalizeIp(ip);
}

// block middleware
app.use((req, res, next) => {
  const ip = getClientIp(req);
  if (blocked.includes(ip)) return res.status(403).send('Access blocked');
  next();
});

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// log endpoint: records client public IP (unique) and optional client-sent local IP
app.post('/api/log', async (req, res) => {
  try {
    const clientIp = getClientIp(req);
    const clientLocalIp = req.body && req.body.localIp ? req.body.localIp : null;

    if (!clientIp) return res.status(400).json({ error: 'Unable to determine client IP' });

    // do not duplicate same public IP
    if (logs.find(l => l.ip === clientIp)) return res.json({ ok: true, message: 'Already logged' });

    // lookup geo info
    let geo = {};
    try {
      const r = await fetch(`https://ipapi.co/${clientIp}/json/`);
      if (r.ok) geo = await r.json();
    } catch (e) {
      geo = {};
    }

    const entry = {
      ip: clientIp,
      localIp: clientLocalIp,
      city: geo.city || null,
      region: geo.region || geo.region_code || null,
      country: geo.country_name || geo.country || null,
      latitude: geo.latitude || geo.lat || null,
      longitude: geo.longitude || geo.lon || null,
      org: geo.org || geo.org_name || null,
      timestamp: new Date().toISOString()
    };

    logs.push(entry);
    writeJSON(LOG_FILE, logs);

    return res.json({ ok: true, entry });
  } catch (e) {
    return res.status(500).json({ error: 'Server error' });
  }
});

// return logs as JSON
app.get('/api/logs', (req, res) => {
  res.json(logs);
});

// block an IP
app.post('/api/block', (req, res) => {
  const ip = normalizeIp(req.body && req.body.ip ? req.body.ip : '');
  if (!ip) return res.status(400).json({ error: 'Missing ip' });
  if (!blocked.includes(ip)) {
    blocked.push(ip);
    writeJSON(BLOCK_FILE, blocked);
  }
  return res.json({ ok: true, blocked: ip });
});

// serve logs page
app.get('/logsip', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'logs.html'));
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
