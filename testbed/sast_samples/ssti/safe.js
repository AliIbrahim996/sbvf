// Safe twins of app.js: request data is passed to templates only as context.
const express = require('express');

const app = express();

app.get('/greet', (req, res) => {
  res.render('greet', { name: req.query.name });
});

module.exports = app;
