"""Safe twins of app.py: user input only ever reaches a template as data."""
from string import Template as Text

from flask import Flask, request, render_template_string

app = Flask(__name__)


@app.route("/greet")
def greet_safe():
    return render_template_string("Hello {{ name }}", name=request.args.get("name", ""))


@app.route("/plain")
def plain_safe():
    return Text("Hello $name").substitute(name="world")
