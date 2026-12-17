// unsafe.js — sinks diversos (injecao de comando, path traversal, SSRF,
// desserializacao, prototype pollution). Fonte nos handlers web/api -> aqui (cross-file).
'use strict';
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const serialize = require('node-serialize');
const _ = require('lodash');
const axios = require('axios');

// #12 Desserializacao insegura (CWE-502): node-serialize avalia _$$ND_FUNC$$_.
function unserialize(payload) {
  return serialize.unserialize(payload);
}

// #13 Path Traversal na leitura (CWE-22)
function readUserFile(name) {
  const full = path.join(__dirname, '..', 'downloads', name);
  return fs.readFileSync(full);
}

// #15 Command Injection (CWE-78): concatena host no shell.
function ping(host) {
  return execSync('ping -c 1 ' + host).toString();
}

// #14 SSRF (CWE-918): busca URL arbitraria fornecida pelo usuario.
async function fetchUrl(url) {
  const r = await axios.get(url, { timeout: 4000 });
  return typeof r.data === 'string' ? r.data.slice(0, 500) : JSON.stringify(r.data).slice(0, 500);
}

// #20 Prototype Pollution (CWE-1321): merge recursivo de objeto controlado.
function mergeSettings(base, patch) {
  return _.merge(base, patch);
}

module.exports = { unserialize, readUserFile, ping, fetchUrl, mergeSettings };
