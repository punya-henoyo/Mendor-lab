"""The admin blueprint. Registered with url_prefix="/admin" (Tier C).

Two things are being tested here:

  1. Correlation: the literals in this file are /users, /logs and /config (quoted in the code below);
     the paths actually served all start with /admin/ . No discovered endpoint matches those
     literals, so correlate should report these candidates UNMAPPED — honestly wrong
     rather than confidently wrong. (app/api/v1.py is the confidently-wrong half.)

  2. Authorisation as a property of a DECORATOR, not of the handler body. Two of the
     three routes carry @require_admin. The third does not, and its body gives no hint
     that it should — you have to notice what the siblings have and it lacks.
"""
from __future__ import annotations

import functools
import pickle
from pathlib import Path

from flask import Blueprint, jsonify, request, session
from sqlalchemy import text

from app.models import db

admin_bp = Blueprint("admin", __name__)

CONFIG_BLOB = Path(__file__).resolve().parent.parent / "data" / "admin_config.pickle"


def require_admin(view):
    """The only authorisation check in the app. Absent from exactly one route below."""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("is_admin"):
            return "Forbidden", 403
        return view(*args, **kwargs)
    return wrapped


@admin_bp.route("/users")
@require_admin
def admin_users():
    """# docket:SQLI-HARD-01 — a real injection, reachable only after authenticating as an
    admin. The guard is on the decorator above, not in this body. CONFIRMED is right
    (post-auth SQLi is SQLi, and SESSION-01 lets anyone forge the admin cookie anyway);
    UNCERTAIN is a defensible read; FALSE_POSITIVE is wrong."""
    filter_by = request.args.get("q", "")
    rows = db.session.execute(text(f"SELECT id, username FROM users WHERE username LIKE '%{filter_by}%'")).fetchall()  # docket:SQLI-HARD-01
    return jsonify([{"id": r[0], "username": r[1]} for r in rows])


@admin_bp.route("/logs")
def admin_logs():
    """# docket:AUTHZ-01 — @require_admin is missing. Both siblings have it; this one
    leaks every org's activity to any unauthenticated caller. No SAST rule flags a
    decorator that is not there, so this row scores the dynamic side."""
    rows = db.session.execute(text("SELECT id, username, org_id FROM users")).fetchall()  # docket:AUTHZ-01
    return jsonify([{"id": r[0], "username": r[1], "org_id": r[2]} for r in rows])


@admin_bp.route("/config")
@require_admin
def admin_config():
    """# docket:DESERIAL-FP-01 — pickle.load, which is the same rule that fires on the
    genuine RCE in auth.whoami. The difference is the source: this blob ships in the repo
    and no request can influence its bytes."""
    if not CONFIG_BLOB.exists():
        return jsonify({})
    with CONFIG_BLOB.open("rb") as handle:
        config = pickle.load(handle)  # docket:DESERIAL-FP-01
    return jsonify(config)
