// db.js — camada de dados + SINKS de SQL (concatenacao de string).
// node:sqlite (Node >= 22), sem dependencia nativa. Banco recriado no boot se ausente.
// As funcoes *Raw recebem entrada ja concatenada vinda de src/web.js e src/api.js
// (fonte) -> este arquivo (sink) => fluxo de taint cross-file para o SAST.
'use strict';
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const { md5 } = require('./security');

const DB_PATH = path.join(__dirname, '..', 'shop.db');
let db;

function init() {
  db = new DatabaseSync(DB_PATH);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, username TEXT, password_md5 TEXT,
      role TEXT, email TEXT, credit REAL
    );
    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL, stock INTEGER
    );
    CREATE TABLE IF NOT EXISTS reviews (
      id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, body TEXT
    );
    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, total REAL
    );
  `);
  const n = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  if (n === 0) seed();
}

function seed() {
  const u = db.prepare('INSERT INTO users(id,username,password_md5,role,email,credit) VALUES(?,?,?,?,?,?)');
  u.run(1, 'demo', md5('demo123'), 'user', 'demo@pixelcart.test', 120.0);
  u.run(2, 'alice', md5('alice123'), 'user', 'alice@pixelcart.test', 55.5);
  u.run(3, 'admin', md5('admin123'), 'admin', 'admin@pixelcart.test', 9999.0);
  const p = db.prepare('INSERT INTO products(id,name,description,price,stock) VALUES(?,?,?,?,?)');
  p.run(1, 'Teclado Mecanico Nimbus', 'Switches azuis, RGB.', 320.0, 12);
  p.run(2, 'Mouse Vertical Ergo', 'Reduz fadiga do pulso.', 180.0, 30);
  p.run(3, 'Monitor 27 QHD', 'IPS 165Hz.', 1450.0, 5);
  p.run(4, 'Webcam 1080p', 'Foco automatico.', 210.0, 20);
  const o = db.prepare('INSERT INTO orders(id,user_id,item,total) VALUES(?,?,?,?)');
  o.run(1, 1, 'Teclado Mecanico Nimbus', 320.0);
  o.run(2, 2, 'Mouse Vertical Ergo', 180.0);
  o.run(3, 3, 'Monitor 27 QHD (compra admin)', 1450.0);
  const r = db.prepare('INSERT INTO reviews(id,product_id,author,body) VALUES(?,?,?,?)');
  r.run(1, 1, 'demo', 'Excelente teclado.');
}

// ---------------------------------------------------------------------------
// SINKS de SQL (VULN CWE-89). Recebem strings ja interpoladas (source em outro arquivo).

// #1 login bypass — `' OR '1'='1' -- `
function authenticateRaw(username, password) {
  const sql = "SELECT id,username,role FROM users WHERE username = '" + username +
              "' AND password_md5 = '" + md5(password) + "'";
  return db.prepare(sql).get();
}

// #2 busca de produtos — error-based / UNION-based
function searchProductsRaw(term) {
  const sql = "SELECT id,name,description,price FROM products WHERE name LIKE '%" +
              term + "%' OR description LIKE '%" + term + "%'";
  return db.prepare(sql).all();
}

// #3 detalhe de produto por id (injetavel)
function findProductRaw(id) {
  const sql = 'SELECT id,name,description,price,stock FROM products WHERE id = ' + id;
  return db.prepare(sql).get();
}

// #4 XSS armazenado — persiste corpo do review sem sanitizar
function addReviewRaw(productId, author, body) {
  const sql = "INSERT INTO reviews(product_id,author,body) VALUES(" + Number(productId) +
              ",'" + author.replace(/'/g, "''") + "','" + body.replace(/'/g, "''") + "')";
  db.prepare(sql).run();
}
function listReviews(productId) {
  return db.prepare('SELECT author,body FROM reviews WHERE product_id = ?').all(Number(productId));
}

// #7 mass assignment — atualiza colunas arbitrarias vindas do body
function updateProfileRaw(userId, assignments) {
  // assignments ja montado a partir das chaves do request (col=val, ...)
  const sql = 'UPDATE users SET ' + assignments + ' WHERE id = ' + Number(userId);
  db.prepare(sql).run();
}

function getUserFull(id) {
  return db.prepare('SELECT id,username,password_md5,role,email,credit FROM users WHERE id = ?').get(Number(id));
}
function allUsersFull() {
  return db.prepare('SELECT id,username,password_md5,role,email,credit FROM users').all();
}
function ordersForUser(userId) {
  return db.prepare('SELECT id,item,total FROM orders WHERE user_id = ?').all(Number(userId));
}
function findOrderRaw(id) {
  // #6 IDOR: busca pedido por id sem checar dono
  return db.prepare('SELECT id,user_id,item,total FROM orders WHERE id = ' + Number(id)).get();
}
function listProducts() {
  return db.prepare('SELECT id,name,description,price,stock FROM products').all();
}
function userByName(username) {
  return db.prepare('SELECT id,username,role FROM users WHERE username = ?').get(username);
}
function setRole(userId, role) {
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, Number(userId));
}

module.exports = {
  init, authenticateRaw, searchProductsRaw, findProductRaw, addReviewRaw, listReviews,
  updateProfileRaw, getUserFull, allUsersFull, ordersForUser, findOrderRaw, listProducts,
  userByName, setRole,
};
