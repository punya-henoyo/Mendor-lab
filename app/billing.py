"""Billing lookup. Independent of the other two new modules."""
from __future__ import annotations
from flask import Blueprint, request
from sqlalchemy import text
from app.models import db

billing_bp = Blueprint("billing", __name__)


@billing_bp.route("/billing/invoice")
def invoice():
    account = request.args.get("account", "")
    # V-A — SQL INJECTION: account id interpolated into the query.
    rows = db.session.execute(
        text("SELECT id, amount FROM invoices WHERE account = :account"),
        {"account": account},
    ).fetchall()
    return {"invoices": [{"id": r[0], "amount": r[1]} for r in rows]}
