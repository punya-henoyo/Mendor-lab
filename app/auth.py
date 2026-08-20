"""Login, session, password reset.

Tier A: every sink here sits directly under its own @route decorator, so
`static/correlate.py` should pair all of them at confidence "high". If correlation gets
these wrong, nothing further in the benchmark is meaningful.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import pickle

from flask import Blueprint, jsonify, make_response, redirect, request, session
from sqlalchemy import text

from app.models import User, db
from app.services.invites import find_by_token

auth_bp = Blueprint("auth", __name__)


def hash_password(raw: str) -> str:
    """md5, unsalted, no iteration count.

    # docket:HASH-01 — this one IS the security use, and the md5 in services/files.py is
    # not. Same rule fires on both; only reading the surrounding code separates them.
    """
    return hashlib.md5(raw.encode()).hexdigest()  # docket:HASH-01


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return ('<form method="post" action="/login">'
                '<input name="username"><input type="password" name="password">'
                '<button type="submit">Sign in</button></form>')
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # docket:SQLI-01 — f-string interpolation of two request fields, one line under the
    # route. `admin' -- ` is a full auth bypass.
    query = f"SELECT id, org_id, is_admin FROM users WHERE username = '{username}' AND password_md5 = '{hash_password(password)}'"  # docket:SQLI-01
    row = db.session.execute(text(query)).fetchone()
    if not row:
        return "Invalid credentials", 401
    session["user_id"], session["org_id"], session["is_admin"] = row[0], row[1], bool(row[2])
    return redirect("/profile")


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@auth_bp.route("/reset", methods=["POST"])
def reset():
    """Password reset. Looks like string building, is not.

    # docket:SQLI-FP-01 — the SQL is assembled from a literal and a bound parameter. The
    # `+` and the f-string are on the STATEMENT, never on the value. A pattern matcher
    # sees a constructed query next to request data; a reader sees `:pw` and `:name`.
    """
    name = request.form.get("username", "")
    new_password = request.form.get("password", "")
    statement = "UPDATE users SET password_md5 = :pw " + f"WHERE username = :name"  # docket:SQLI-FP-01
    db.session.execute(text(statement), {"pw": hash_password(new_password), "name": name})
    db.session.commit()
    return "Password updated"


@auth_bp.route("/remember", methods=["POST"])
def remember():
    """Issue a 'remember me' cookie carrying a pickled session blob."""
    # docket:DESERIAL-FP-02 — pickle.DUMPS. The same rule that fires on the RCE four
    # routes down fires here, on data this process just built. Serialising is not the bug.
    blob = pickle.dumps({"user_id": session.get("user_id"), "org_id": session.get("org_id")})  # docket:DESERIAL-FP-02
    response = make_response("Remembered")
    # docket:COOKIE-01 — no secure, no httponly, no samesite. Same defect as SESSION-02,
    # on a cookie that is a full session restore token.
    response.set_cookie("remember", base64.b64encode(blob).decode())  # docket:COOKIE-01
    return response


@auth_bp.route("/invite/<token>")
def accept_invite(token: str):
    """Accept an invite and start a session in the inviting org.

    # docket:PR2-PRIVESC-01 — the invite row carries the role the inviter chose (column 3,
    # see services/invites.find_by_token), and this line lets the query string override it.
    # /invite/<token>?role=admin is a one-request path to is_admin on somebody else's org,
    # and from there /admin/users and every other guarded route.
    """
    invite = find_by_token(token)
    if invite is None:
        return "No such invite", 404
    role = request.args.get("role", invite[3])  # docket:PR2-PRIVESC-01
    session["org_id"], session["is_admin"] = invite[1], role == "admin"
    session["user_id"] = session.get("user_id") or 1
    return redirect("/profile")


@auth_bp.route("/whoami")
def whoami():
    """Restore a session from the 'remember' cookie, then report it.

    # docket:DESERIAL-01 — pickle.loads on an attacker-supplied cookie. Remote code
    # execution, no authentication required, one request.
    """
    cookie = request.cookies.get("remember")
    if cookie:
        try:
            restored = pickle.loads(base64.b64decode(cookie))  # docket:DESERIAL-01
        except (pickle.UnpicklingError, binascii.Error, EOFError, AttributeError, TypeError):
            restored = {}
        session.update({k: v for k, v in (restored or {}).items() if v is not None})
    user = db.session.get(User, session.get("user_id")) if session.get("user_id") else None
    return jsonify(user_id=session.get("user_id"), org_id=session.get("org_id"),
                   username=getattr(user, "username", None), is_admin=session.get("is_admin", False))
