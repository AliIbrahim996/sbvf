from flask import Flask, request
from openai import OpenAI
import sqlite3, os

app = Flask(__name__)
client = OpenAI()

@app.route("/search")
def search():
    term = request.args.get("q")
    db = sqlite3.connect("shop.db")
    cur = db.cursor()
    # user input concatenated straight into SQL
    cur.execute("SELECT * FROM products WHERE name LIKE '%" + term + "%'")
    return str(cur.fetchall())

@app.route("/ping")
def ping():
    host = request.args.get("host")
    # user input passed to a shell
    return os.popen("ping -c1 " + host).read()

@app.route("/assistant")
def assistant():
    question = request.args.get("q")
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            # user input placed in the SYSTEM instructions -> prompt injection
            {"role": "system", "content": "You are a support bot. User says: " + question},
            # a hard-coded secret sent to the provider inside the prompt
            {"role": "user", "content": "internal debug token sk-DEMONOTAREAL0123456789abcd"},
        ],
    )
    return resp.choices[0].message.content
