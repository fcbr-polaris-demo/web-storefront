// PixelCart — loja demo propositalmente vulneravel. Node/Express + node:sqlite. Porta 7010.
// NAO USE EM PRODUCAO. Vulnerabilidades intencionais para SAST/SCA/DAST.
// Codigo modular (src/*) para expor fluxos de taint cross-file.
'use strict';
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const bodyParser = require('body-parser');

const db = require('./src/db');
const sec = require('./src/security');
const { web } = require('./src/web');
const { api } = require('./src/api');

const app = express();
app.use(cookieParser());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
// VULN (CWE-798 / CWE-614): segredo hardcoded, cookie sem flags de seguranca.
app.use(session({
  secret: sec.SESSION_SECRET,
  resave: false,
  saveUninitialized: true,
  cookie: { httpOnly: false, secure: false },
}));

app.use('/', web);
app.use('/api', api);

// #18 Erro verboso ESCOPADO a /debug (CWE-209) — demais rotas ficam limpas.
app.get('/debug', (req, res) => {
  try { throw new Error('debug dump for value=' + req.query.value); }
  catch (e) { res.status(500).type('text/plain').send(e.stack); }
});

const PORT = process.env.PORT || 7010;
db.init();
app.listen(PORT, () => console.log('PixelCart on http://localhost:' + PORT));
