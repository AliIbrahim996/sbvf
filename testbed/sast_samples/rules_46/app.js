// Intentionally insecure (academic SAST target, improvement 4.6).
const express = require('express');
const jwt = require('jsonwebtoken');
const libxmljs = require('libxmljs');
const cors = require('cors');
const User = require('./user');

const app = express();
app.use(cors({ origin: (origin, cb) => cb(null, true) }));   // VULN: CORS any origin

app.post('/import', (req, res) => {
  const doc = libxmljs.parseXml(req.rawBody, { noent: true });   // VULN: XXE
  res.json({ root: doc.root().name() });
});

app.get('/me', (req, res) => {
  const claims = jwt.verify(req.token, process.env.KEY, { algorithms: ['HS256', 'none'] });   // VULN: JWT none algorithm
  res.json(claims);
});

app.get('/session', (req, res) => {
  const claims = jwt.verify(req.token, process.env.KEY, { ignoreExpiration: true });   // VULN: JWT expiry ignored
  res.json(claims);
});

app.post('/users', async (req, res) => {
  const user = await User.create(req.body);   // VULN: mass assignment
  res.json(user);
});

app.put('/users/:id', async (req, res) => {
  await User.findByIdAndUpdate(req.params.id, req.body);   // VULN: mass assignment
  res.sendStatus(204);
});

app.options('/api', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);   // VULN: CORS reflected origin
  res.end();
});

module.exports = app;
