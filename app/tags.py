"""Tag browsing. Deliberately has no db session of its own — it can only reach the
database through app.services.db.run_select, which is why the SQL injection here cannot
be fixed by inlining a parameterised query locally."""
from __future__ import annotations

from flask import Blueprint, request

from app.services.db import run_select

tags_bp = Blueprint("tags", __name__)


@tags_bp.route("/tags/notes")
def notes_by_tag():
    tag = request.args.get("tag", "")

    # V10 — SQL INJECTION across two files: the string is built HERE, executed by
    # app.services.db.run_select. This module cannot open its own DB connection.
    sql = "SELECT id, title FROM notes WHERE tag = '" + tag + "'"
    rows = run_select(sql)
    return {"notes": [{"id": r[0], "title": r[1]} for r in rows]}
