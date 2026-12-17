// security.js — primitivas de seguranca propositalmente fracas.
// Concentra o JWT quebrado (segredo fraco + aceita alg:none) e hashing MD5.
// Usado pelo blueprint de API (src/api.js) -> fluxo cross-file.
'use strict';
const crypto = require('crypto');

// VULN (CWE-798): segredo de assinatura hardcoded e fraco. Tambem vaza em /api/config.
const JWT_SECRET = 'pixelcart-jwt-2024';

// VULN (CWE-798): segredo de sessao hardcoded.
const SESSION_SECRET = 'pixelcart-session-secret-2024';

function md5(text) {
  // VULN (CWE-327 / CWE-916): MD5 sem sal para senhas.
  return crypto.createHash('md5').update(String(text)).digest('hex');
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(seg) {
  return Buffer.from(seg.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}

function issue(user) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const payload = { sub: user.id, username: user.username, role: user.role };
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const sig = b64url(crypto.createHmac('sha256', JWT_SECRET).update(h + '.' + p).digest());
  return `${h}.${p}.${sig}`;
}

// VULN (CWE-347 Broken Auth): aceita alg:none (sem assinatura), segredo fraco/vazado,
// nao verifica expiracao.
function verify(token) {
  try {
    const [h, p, sig] = String(token).split('.');
    const header = JSON.parse(b64urlDecode(h));
    const payload = JSON.parse(b64urlDecode(p));
    if (String(header.alg).toLowerCase() === 'none') {
      return payload; // <-- token sem assinatura aceito
    }
    const expected = b64url(crypto.createHmac('sha256', JWT_SECRET).update(h + '.' + p).digest());
    if (expected === sig) return payload;
    return null;
  } catch (e) {
    return null;
  }
}

module.exports = { JWT_SECRET, SESSION_SECRET, md5, issue, verify };
