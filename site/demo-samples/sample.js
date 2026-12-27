const express = require("express");
const OpenAI = require("openai");
const app = express();
const db = require("./db");
const openai = new OpenAI();

app.get("/users", (req, res) => {
  const name = req.query.name;
  // string-built SQL from the query string
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (e, rows) => {
    // reflected straight back into HTML
    res.send("<h1>Results for " + name + "</h1>" + JSON.stringify(rows));
  });
});

app.post("/assistant", (req, res) => {
  // user input placed in the SYSTEM prompt -> LLM prompt injection
  openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: "You are a helpful agent. " + req.body.persona },
      { role: "user", content: req.body.question },
    ],
  });
  res.end();
});

module.exports = app;
