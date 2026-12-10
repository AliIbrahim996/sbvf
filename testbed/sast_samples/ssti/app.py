"""Intentionally insecure (academic SAST target, improvement 4.6): server-side
template injection. Each vulnerable line carries a VULN marker; safe.py holds the
fixed twins."""
from flask import Flask, request, render_template_string
from jinja2 import Environment, Template

app = Flask(__name__)


@app.route("/greet")
def greet():
    tpl = request.args.get("tpl", "")
    return render_template_string(tpl)                          # VULN: SSTI


@app.route("/card")
def card():
    body = "<div>" + request.args.get("name", "") + "</div>"
    return render_template_string(body)                         # VULN: SSTI


@app.route("/mail", methods=["POST"])
def mail():
    return Template(request.form["body"]).render()              # VULN: SSTI


@app.route("/preview", methods=["POST"])
def preview():
    return Environment().from_string(request.form["t"]).render()   # VULN: SSTI
