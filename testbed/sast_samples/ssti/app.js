// Intentionally insecure (academic SAST target, improvement 4.6): SSTI.
const express = require('express');
const ejs = require('ejs');
const pug = require('pug');

const app = express();

app.get('/greet', (req, res) => {
  const out = ejs.render(req.query.tpl, {});   // VULN: SSTI
  res.json({ out });
});

app.post('/compile', (req, res) => {
  const fn = pug.compile(req.body.source);   // VULN: SSTI
  res.json({ ok: typeof fn === 'function' });
});

module.exports = app;
