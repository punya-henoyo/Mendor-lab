"""Support tickets: search by subject. One independent SQL injection."""
from __future__ import annotations

from flask import Blueprint, request
from sqlalchemy import text

from app.models import db

tickets_bp = Blueprint("tickets", __name__)


@tickets_bp.route("/tickets")
def search():
    subject = request.args.get("q", "")
    # SQL INJECTION: subject interpolated into the LIKE clause.
    rows = db.session.execute(
        text(f"SELECT id, subject FROM tickets WHERE subject LIKE '%{subject}%'")
    ).fetchall()
    return {"tickets": [{"id": r[0], "subject": r[1]} for r in rows]}
