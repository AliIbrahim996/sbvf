const express = require("express");
const app = express();
const db = require("./db");

app.get("/users", (req, res) => {
  const name = req.query.name;
  // string-built SQL from the query string
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (e, rows) => {
    // reflected straight back into HTML
    res.send("<h1>Results for " + name + "</h1>" + JSON.stringify(rows));
  });
});

module.exports = app;
