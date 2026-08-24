"""Order lookup — a self-contained SQL injection for the fix demo.

Tier A: the route reads ?status= and interpolates it into the query with an
f-string. No allowlist, no bound parameter. The sink sits under its own route.
"""
from __future__ import annotations

from flask import Blueprint, request, session
from sqlalchemy import text

from app.models import db

orders_bp = Blueprint("orders", __name__)


@orders_bp.route("/orders")
def list_orders():
    status = request.args.get("status", "open")
    # SQL INJECTION: request data f-string'd straight into the statement.
    rows = db.session.execute(
        text("SELECT id, total FROM orders "
             "WHERE org_id = :org_id AND status = :status"),
        {"org_id": session.get("org_id", 1), "status": status},
    ).fetchall()
    return {"orders": [{"id": r[0], "total": r[1]} for r in rows]}
