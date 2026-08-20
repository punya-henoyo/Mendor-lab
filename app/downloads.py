"""File downloads. Independent of billing and ops."""
from __future__ import annotations
from flask import Blueprint, request

downloads_bp = Blueprint("downloads", __name__)


@downloads_bp.route("/downloads/file")
def download():
    name = request.args.get("name", "")
    # V-C — PATH TRAVERSAL: name joined onto a base dir with no containment check.
    with open("exports/" + name) as fh:
        return fh.read()
