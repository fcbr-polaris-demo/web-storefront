# VULN_NOTES — PixelCart (javascript-shop) — INTERNO

> Alvo propositalmente vulneravel (SAST/SCA/DAST). Marca ficticia/neutra. Rodar somente local.
> **Nao usar em producao. Nao expor a internet.**

## Como rodar
```bash
cd javascript-shop
npm install
npm start          # sobe em http://localhost:7010
```
Porta **7010**. Node >= 22 (usa `node:sqlite`, sem dependencia nativa). Banco `shop.db` recriado no boot se ausente.

## Usuarios de teste
| usuario | senha    | papel |
|---------|----------|-------|
| demo    | demo123  | user  |
| alice   | alice123 | user  |
| admin   | admin123 | admin |

## Estrutura (modularizada para fluxos cross-file)
- `server.js` — bootstrap Express + sessao (segredo hardcoded) + `/debug` (erro escopado).
- `src/web.js` — **fontes** web (req.body/query/params); XSS refletido e armazenado em HTML.
- `src/api.js` — **fontes** API JSON; JWT quebrado; endpoints OWASP API Top 10.
- `src/db.js` — **sinks de SQL** (concatenacao) + seed.
- `src/security.js` — JWT quebrado (segredo fraco, aceita `alg:none`) + MD5.
- `src/unsafe.js` — sinks: desserializacao, path traversal, SSRF, cmd injection, prototype pollution.

## Dependencias vulneraveis (SCA — CVEs reais)
| pacote | versao | exemplo de CVE |
|--------|--------|----------------|
| lodash | 4.17.11 | CVE-2019-10744 (prototype pollution) |
| jsonwebtoken | 0.4.0 | CVE-2015-9235 / alg confusion |
| minimist | 1.2.0 | CVE-2020-7598 (prototype pollution) |
| node-serialize | 0.0.4 | CVE-2017-5941 (RCE via unserialize) |
| marked | 0.3.6 | CVE-2017-1000427 / ReDoS |
| axios | 0.18.0 | CVE-2019-10742 / SSRF-adjacent |
| handlebars | 4.0.11 | CVE-2019-19919 (prototype pollution) |
| express-session | 1.15.6 | advisories de sessao |

## Vulnerabilidades

| # | Vulnerabilidade | CWE | OWASP | Arquivo(s) / sink | PoC | Detectavel por |
|---|-----------------|-----|-------|-------------------|-----|----------------|
| 1 | SQLi login bypass **cross-file** | CWE-89 | A03 | `web.js:/login` / `api.js:/api/login` -> `db.js:authenticateRaw` | `POST /api/login {"username":"admin' -- ","password":"x"}` -> retorna token admin (verificado) | SAST, DAST |
| 2 | SQLi busca (**error-based**/UNION) **cross-file** | CWE-89 | A03 | `web.js:/search` -> `db.js:searchProductsRaw` | `/search?q=x'` mostra `SQL error: unrecognized token` (verificado); `q=zzz%' UNION SELECT id,username,password_md5,price FROM users -- ` | SAST, DAST |
| 3 | SQLi detalhe de produto | CWE-89 | A03 | `web.js:/product/:id` -> `db.js:findProductRaw` | `/product/0 OR 1=1` | SAST, DAST |
| 4 | XSS armazenado (reviews) **cross-file** | CWE-79 | A03 | `web.js:/product/:id/review` -> `db.js:addReviewRaw` -> render sem encode | `POST /product/1/review body=<script>alert(1)</script>` | SAST, DAST |
| 5 | XSS refletido (busca) | CWE-79 | A03 | `web.js:/search` (`q` ecoado no HTML) | `/search?q=<script>alert(1)</script>` (verificado) | SAST, DAST |
| 6 | IDOR / BOLA pedido | CWE-639 | A01/API1 | `web.js:/order/:id` -> `db.js:findOrderRaw` | `/order/3` (pedido do admin) | DAST |
| 7 | Mass Assignment (escalada) **cross-file** | CWE-915 | A04/A08 | `web.js:/profile` -> `db.js:updateProfileRaw` | `POST /profile role=admin` promove a admin | SAST, DAST |
| 8 | JWT quebrado (`alg:none` + segredo fraco) | CWE-347 | A07/API2 | `security.js:verify` | token `{"alg":"none"}` aceito em `/api/me` (verificado) | SAST, DAST |
| 9 | Excessive Data Exposure | CWE-200 | API3 | `api.js:/me`,`/users/:id` -> `db.js:getUserFull` | `/api/me` retorna `password_md5` (verificado) | DAST |
| 10 | BFLA (funcao admin) | CWE-862 | API5 | `api.js:/admin/users/:id/role` | `POST /api/admin/users/1/role?role=admin` com token comum | DAST |
| 11 | Improper Inventory | CWE-668 | API9 | `api.js:/internal/dump` | despeja todos os hashes | DAST |
| 12 | Desserializacao insegura **cross-file** | CWE-502 | A08 | `api.js:/import` -> `unsafe.js:unserialize` (node-serialize) | payload com `_$$ND_FUNC$$_` | SAST, SCA |
| 13 | Path Traversal (leitura) **cross-file** | CWE-22 | A01 | `api.js:/download` -> `unsafe.js:readUserFile` | `/api/download?file=../server.js` (verificado) | SAST, DAST |
| 14 | SSRF **cross-file** | CWE-918 | A10 | `api.js:/fetch` -> `unsafe.js:fetchUrl` | `/api/fetch?url=http://169.254.169.254/latest/meta-data/` | SAST, DAST |
| 15 | Command Injection **cross-file** | CWE-78 | A03 | `api.js:/admin/ping` -> `unsafe.js:ping` (execSync) | `/api/admin/ping?host=127.0.0.1;id` | SAST, DAST |
| 16 | Segredo hardcoded (+ vaza em /config) | CWE-798 | A02 | `security.js` -> `api.js:/config` | `GET /api/config` (verificado) | SAST, DAST |
| 17 | Cripto fraca (MD5 sem sal) | CWE-327 | A02 | `security.js:md5` | senhas em MD5 | SAST |
| 18 | Erro verboso ESCOPADO | CWE-209 | A05 | `server.js:/debug` (unico) + error-based em /search | `GET /debug?value=abc` | DAST |
| 19 | Open Redirect | CWE-601 | A01 | `web.js:/go` | `/go?url=https://evil.example` | SAST, DAST |
| 20 | Prototype Pollution **cross-file** | CWE-1321 | A08 | `api.js:/settings` -> `unsafe.js:mergeSettings` (lodash.merge) | `POST /api/settings {"__proto__":{"polluted":true}}` | SAST, SCA |
| 21 | Cookie de sessao inseguro | CWE-614/CWE-1004 | A05 | `server.js` (httpOnly:false, secure:false) | inspecionar Set-Cookie | SAST |

**Fluxos cross-file (SAST taint):** #1,#2,#3,#4,#7 (web.js/api.js -> db.js); #12,#13,#14,#15,#20 (api.js -> unsafe.js); #8,#16 (api.js -> security.js).
