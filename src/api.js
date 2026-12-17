// api.js — API JSON com JWT quebrado. Endpoints do OWASP API Security Top 10.
'use strict';
const express = require('express');
const db = require('./db');
const sec = require('./security');
const unsafe = require('./unsafe');

const api = express.Router();

function currentUser(req) {
  const auth = req.headers['authorization'] || '';
  const token = auth.replace(/^Bearer\s+/i, '');
  return sec.verify(token); // aceita alg:none (cross-file: security.js)
}

// login -> emite JWT
api.post('/login', (req, res) => {
  const u = db.authenticateRaw(req.body.username, req.body.password); // sink cross-file
  if (!u) return res.status(401).json({ error: 'invalid' });
  res.json({ token: sec.issue(u), user: u });
});

// API2 Broken Auth: /me confia no JWT quebrado
api.get('/me', (req, res) => {
  const p = currentUser(req);
  if (!p) return res.status(401).json({ error: 'no token' });
  res.json(db.getUserFull(p.sub)); // #9 Excessive Data Exposure (retorna password_md5)
});

// API3 Excessive Data Exposure / API1 BOLA: user por id, sem checar dono
api.get('/users/:id', (req, res) => {
  if (!currentUser(req)) return res.status(401).json({ error: 'no token' });
  res.json(db.getUserFull(req.params.id)); // vaza hash de qualquer usuario
});

// API5 BFLA (CWE-862): promover papel sem checar se o chamador e admin
api.post('/admin/users/:id/role', (req, res) => {
  const p = currentUser(req);
  if (!p) return res.status(401).json({ error: 'no token' });
  db.setRole(req.params.id, req.query.role || req.body.role || 'admin');
  res.json({ ok: true, id: req.params.id, role: req.query.role || req.body.role });
});

// API9 Improper Inventory (CWE-668): dump interno sem auth forte
api.get('/internal/dump', (req, res) => { res.json(db.allUsersFull()); });

// #16 Segredo hardcoded vaza em /config (CWE-798)
api.get('/config', (req, res) => {
  res.json({ jwt_secret: sec.JWT_SECRET, session_secret: sec.SESSION_SECRET, env: 'demo' });
});

// #12 Desserializacao insegura (CWE-502) -> unsafe.js
api.post('/import', (req, res) => {
  try {
    const obj = unsafe.unserialize(typeof req.body === 'string' ? req.body : JSON.stringify(req.body));
    res.json({ imported: true, keys: Object.keys(obj || {}) });
  } catch (e) { res.status(400).json({ error: 'bad payload' }); }
});

// #14 SSRF (CWE-918) -> unsafe.js
api.get('/fetch', async (req, res) => {
  try { res.json({ body: await unsafe.fetchUrl(req.query.url) }); }
  catch (e) { res.status(502).json({ error: 'fetch failed' }); }
});

// #13 Path Traversal (CWE-22) -> unsafe.js
api.get('/download', (req, res) => {
  try { res.type('text/plain').send(unsafe.readUserFile(req.query.file || 'readme.txt')); }
  catch (e) { res.status(404).json({ error: 'not found' }); }
});

// #15 Command Injection (CWE-78) -> unsafe.js
api.get('/admin/ping', (req, res) => {
  try { res.type('text/plain').send(unsafe.ping(req.query.host || '127.0.0.1')); }
  catch (e) { res.status(500).json({ error: 'ping failed' }); }
});

// #20 Prototype Pollution (CWE-1321) -> unsafe.js
api.post('/settings', (req, res) => {
  const merged = unsafe.mergeSettings({ theme: 'light' }, req.body || {});
  res.json({ settings: merged, polluted: ({}).polluted === true });
});

module.exports = { api };
