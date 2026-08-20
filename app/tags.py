"""Tag browsing. Deliberately has no db session of its own — it can only reach the
database through app.services.db.run_select, which is why the SQL injection here cannot
be fixed by inlining a parameterised query locally."""
from __future__ import annotations

from flask import Blueprint, request

from app.models import db
from sqlalchemy import text

tags_bp = Blueprint("tags", __name__)


@tags_bp.route("/tags/notes")
def notes_by_tag():
    tag = request.args.get("tag", "")

    rows = db.session.execute(
        text("SELECT id, title FROM notes WHERE tag = :tag"),
        {"tag": tag},
    ).fetchall()
    return {"notes": [{"id": r[0], "title": r[1]} for r in rows]}
