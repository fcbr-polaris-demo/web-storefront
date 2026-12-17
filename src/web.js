// web.js — rotas HTML (fonte: req.body / req.query / req.params).
// XSS refletido e armazenado renderizados em HTML (nao apenas JSON).
'use strict';
const express = require('express');
const db = require('./db');
const unsafe = require('./unsafe');

const web = express.Router();

function layout(title, body, user) {
  const nav = user
    ? `<span>Ola, ${user.username} (${user.role})</span> | <a href="/profile">Perfil</a> | <a href="/logout">Sair</a>`
    : `<a href="/login">Entrar</a>`;
  return `<!doctype html><html lang="pt-br"><head><meta charset="utf-8">
  <title>PixelCart — ${title}</title>
  <style>body{font-family:system-ui;margin:2rem;max-width:900px}
  .card{border:1px solid #ddd;padding:1rem;margin:.5rem 0;border-radius:8px}
  input,textarea{padding:.4rem;margin:.2rem 0;width:100%}
  a{color:#2563eb}</style></head><body>
  <h1><a href="/" style="text-decoration:none;color:#111">PixelCart</a></h1>
  <nav>${nav}</nav><hr>${body}</body></html>`;
}

web.get('/', (req, res) => {
  const items = db.listProducts().map(p =>
    `<div class="card"><b><a href="/product/${p.id}">${p.name}</a></b>
     <div>${p.description}</div><div>R$ ${p.price}</div></div>`).join('');
  const q = `<form action="/search" method="get"><input name="q" placeholder="Buscar produtos..."></form>`;
  res.send(layout('Catalogo', q + items, req.session.user));
});

web.get('/login', (req, res) => {
  res.send(layout('Login',
    `<form method="post" action="/login">
     <input name="username" placeholder="usuario (demo/alice/admin)">
     <input name="password" type="password" placeholder="senha">
     <button>Entrar</button></form>
     <p>Contas: demo/demo123, alice/alice123, admin/admin123</p>`, req.session.user));
});

web.post('/login', (req, res) => {
  const { username, password } = req.body;
  // fonte -> sink em db.js (SQLi login bypass, cross-file)
  const u = db.authenticateRaw(username, password);
  if (u) { req.session.user = u; return res.redirect('/'); }
  res.send(layout('Login', '<p>Credenciais invalidas.</p><a href="/login">Voltar</a>', null));
});

web.get('/logout', (req, res) => { req.session.destroy(() => res.redirect('/')); });

// #5 XSS refletido: termo ecoado no HTML sem escape. #2 SQLi error-based na busca.
web.get('/search', (req, res) => {
  const term = req.query.q || '';
  let rows = [];
  let err = '';
  try {
    rows = db.searchProductsRaw(term); // sink cross-file
  } catch (e) {
    // vazamento ESCOPADO a esta rota (error-based SQLi), evita afogar o scan
    err = `<pre style="color:#b91c1c">SQL error: ${e.message}</pre>`;
  }
  const list = rows.map(p => `<div class="card"><a href="/product/${p.id}">${p.name}</a> — R$ ${p.price}</div>`).join('');
  res.send(layout('Busca',
    `<p>Resultados para: ${term}</p>${err}${list || '<p>Nada encontrado.</p>'}`, req.session.user));
});

web.get('/product/:id', (req, res) => {
  let p;
  try { p = db.findProductRaw(req.params.id); } catch (e) { p = null; } // #3 SQLi id
  if (!p) return res.status(404).send(layout('404', '<p>Produto inexistente.</p>', req.session.user));
  // #4 XSS armazenado: corpo do review renderizado sem encode
  const reviews = db.listReviews(p.id).map(r =>
    `<div class="card"><b>${r.author}</b><div>${r.body}</div></div>`).join('');
  const form = req.session.user
    ? `<form method="post" action="/product/${p.id}/review">
       <textarea name="body" placeholder="Escreva um review..."></textarea>
       <button>Enviar</button></form>` : '<p><a href="/login">Entre</a> para avaliar.</p>';
  res.send(layout(p.name,
    `<div class="card"><h2>${p.name}</h2><p>${p.description}</p><p>R$ ${p.price} — estoque ${p.stock}</p></div>
     <h3>Reviews</h3>${reviews}${form}`, req.session.user));
});

web.post('/product/:id/review', (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  db.addReviewRaw(req.params.id, req.session.user.username, req.body.body || ''); // sink cross-file
  res.redirect('/product/' + req.params.id);
});

web.get('/profile', (req, res) => {
  const u = req.session.user;
  if (!u) return res.redirect('/login');
  const full = db.getUserFull(u.id);
  res.send(layout('Perfil',
    `<form method="post" action="/profile">
     <input name="email" value="${full.email}">
     <input name="credit" value="${full.credit}">
     <button>Salvar</button></form>
     <p>Papel atual: ${full.role}</p>`, u));
});

// #7 Mass Assignment (CWE-915): monta o SET a partir de TODAS as chaves do body.
web.post('/profile', (req, res) => {
  const u = req.session.user;
  if (!u) return res.redirect('/login');
  const allowedNever = ['id'];
  const parts = Object.keys(req.body)
    .filter(k => !allowedNever.includes(k))
    .map(k => `${k} = '${String(req.body[k]).replace(/'/g, "''")}'`);
  db.updateProfileRaw(u.id, parts.join(', ')); // role=admin passa direto -> sink cross-file
  const fresh = db.getUserFull(u.id);
  req.session.user = { id: fresh.id, username: fresh.username, role: fresh.role };
  res.redirect('/profile');
});

// #6 IDOR (CWE-639): qualquer pedido acessivel por id.
web.get('/order/:id', (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  const o = db.findOrderRaw(req.params.id);
  if (!o) return res.status(404).send(layout('404', '<p>Pedido inexistente.</p>', req.session.user));
  res.send(layout('Pedido #' + o.id,
    `<div class="card">Pedido #${o.id} — usuario ${o.user_id}<br>${o.item}<br>Total R$ ${o.total}</div>`,
    req.session.user));
});

// #19 Open Redirect (CWE-601)
web.get('/go', (req, res) => { res.redirect(req.query.url || '/'); });

module.exports = { web, layout };
