#!/usr/bin/env python3

import os
from datetime import datetime, timezone
from urllib.parse import quote
from jinja2 import Environment, FileSystemLoader, select_autoescape

BASE_DIR = "/srv/www"
env = Environment(
    loader=FileSystemLoader("/opt/templates"),
    autoescape=select_autoescape(["html", "xml"]),
)
template = env.get_template("index.html")


def application(environ):
    req_path = environ.get("PATH_INFO", "/")
    
    entries = []
    html = template.render(path=req_path, entries=entries).encode("utf-8")
    return [html]

environ = {
    "PATH_INFO": "/"
}

print(f'html: {application(environ)}')
