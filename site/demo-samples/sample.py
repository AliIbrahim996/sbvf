from flask import Flask, request
import sqlite3, os

app = Flask(__name__)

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
