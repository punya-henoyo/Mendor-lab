"""File downloads. Independent of billing and ops."""
from __future__ import annotations
import os
from flask import Blueprint, request

downloads_bp = Blueprint("downloads", __name__)

EXPORTS_DIR = os.path.abspath("exports")


@downloads_bp.route("/downloads/file")
def download():
    name = request.args.get("name", "")
    # V-C — PATH TRAVERSAL: name joined onto a base dir with no containment check.
    path = os.path.realpath(os.path.join(EXPORTS_DIR, name))
    if os.path.commonpath([EXPORTS_DIR, path]) != EXPORTS_DIR:
        return "invalid path", 400
    with open(path) as fh:
        return fh.read()
