# PixelCart (javascript-shop)

Loja de e-commerce **propositalmente vulneravel** (Node.js / Express + `node:sqlite`) para
demonstracao de SAST, SCA e DAST. Marca ficticia. **Uso local apenas — nao expor a internet.**

```bash
npm install
npm start     # http://localhost:7010
```

- Login por sessao/cookie + API JSON com JWT (quebrado).
- 21 vulnerabilidades catalogadas com CWE/OWASP em [`VULN_NOTES.md`](VULN_NOTES.md).
- Dependencias npm desatualizadas com CVEs reais (SCA).
- Fluxos de taint cross-file (`web.js`/`api.js` -> `db.js`/`unsafe.js`).

Parte da suite FCBR-AppSec. Porta **7010**.
