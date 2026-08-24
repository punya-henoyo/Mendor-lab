"""Billing: invoice lookup by customer. One independent SQL injection."""
from __future__ import annotations

from flask import Blueprint, request
from sqlalchemy import text

from app.models import db

billing_bp = Blueprint("billing", __name__)


@billing_bp.route("/billing/invoices")
def invoices():
    customer = request.args.get("customer", "")
    # SQL INJECTION: customer id interpolated into the query.
    rows = db.session.execute(
        text(f"SELECT id, amount FROM invoices WHERE customer = '{customer}'")
    ).fetchall()
    return {"invoices": [{"id": r[0], "amount": r[1]} for r in rows]}
