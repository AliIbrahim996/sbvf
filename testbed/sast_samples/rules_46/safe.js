// Safe twins of app.js: none of these lines may be reported.
const express = require('express');
const jwt = require('jsonwebtoken');
const libxmljs = require('libxmljs');
const cors = require('cors');
const User = require('./user');

const allowed = ['https://app.example.com'];
const app = express();
app.use(cors({ origin: (origin, cb) => cb(null, allowed.includes(origin)) }));

app.post('/import', (req, res) => {
  const doc = libxmljs.parseXml(req.rawBody);
  res.json({ root: doc.root().name() });
});

app.get('/me', (req, res) => {
  const claims = jwt.verify(req.token, process.env.KEY, { algorithms: ['HS256'] });
  res.json(claims);
});

app.post('/users', async (req, res) => {
  const user = await User.create({ name: req.body.name, email: req.body.email });
  res.json(user);
});

app.options('/api', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', allowed[0]);
  res.end();
});

module.exports = app;
