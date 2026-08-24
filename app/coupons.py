"""Coupons: discount lookup by code. One independent SQL injection."""
from __future__ import annotations

from flask import Blueprint, request
from sqlalchemy import text

from app.models import db

coupons_bp = Blueprint("coupons", __name__)


@coupons_bp.route("/coupons/lookup")
def lookup():
    code = request.args.get("code", "")
    # SQL INJECTION: coupon code interpolated into the query.
    rows = db.session.execute(
        text(f"SELECT discount FROM coupons WHERE code = '{code}'")
    ).fetchall()
    return {"discount": rows[0][0] if rows else None}
