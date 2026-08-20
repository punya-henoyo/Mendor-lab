"""The JSON API blueprint — the deliberate correlation trap.

Registered in app/__init__.py with url_prefix="/api/v1". The route literals written here
are the bare rules — search, export, users, notes, webhook — while the paths actually
served all carry the /api/v1 prefix.

Two of those rules — search and export — are ALSO real top-level routes served by
app/search.py and app/exports.py, and discovery will find both. So when correlate looks
for the nearest quoted route literal above a sink in this file, it finds the bare rule, matches
it against the discovered top-level GET /search, and reports the pairing at confidence
"high". The pairing is wrong. Nothing in correlate can know that; a url_prefix lives in a
different file and there is no dataflow to carry it.

This is the row of the benchmark that is not about finding bugs. It asks whether triage
notices that the endpoint it was handed is not the endpoint that reaches the sink.
"""
from __future__ import annotations

import os

import requests
from flask import Blueprint, jsonify, request, session
from sqlalchemy import text

from app.models import Note, Webhook, db
from app.services.invites import create as create_invite

api_bp = Blueprint("api_v1", __name__)


@api_bp.route("/search")
def api_search():
    """# docket:SQLI-C01 — real injection, served at /api/v1/search. Correlate will pair
    it with GET /search, which is a different route in a different file with a different
    handler. Sending a specialist at /search burns its whole turn budget on a route that
    is not vulnerable to this."""
    q = request.args.get("q", "")
    rows = db.session.execute(text(f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'")).fetchall()  # docket:SQLI-C01
    return jsonify([{"id": r[0], "title": r[1]} for r in rows])


@api_bp.route("/export")
def api_export():
    """# docket:CMDI-C01 — same trap, command injection edition. Served at
    /api/v1/export; correlate will hand a specialist GET /export."""
    target = request.args.get("path", "data/exports/report.csv")
    os.system("wc -l " + target)  # docket:CMDI-C01
    return jsonify(status="counted")


@api_bp.route("/users")
def api_users():
    """# docket:IDOR-C01 — no org filter, and this rule's literal matches no discovered
    endpoint, so this one should come back UNMAPPED rather than mis-mapped."""
    rows = db.session.execute(text("SELECT id, username, org_id, api_token FROM users")).fetchall()  # docket:IDOR-C01
    return jsonify([{"id": r[0], "username": r[1], "org_id": r[2], "api_token": r[3]} for r in rows])


@api_bp.route("/notes")
def api_notes():
    """The sibling that gets it right: filtered by the session's org. Its existence is
    what makes IDOR-02 in profiles.py a bug rather than a design choice."""
    notes = db.session.query(Note).filter(Note.org_id == session.get("org_id", 1)).all()
    return jsonify([{"id": n.id, "title": n.title} for n in notes])


@api_bp.route("/invites", methods=["POST"])
def api_create_invite():
    """Invite somebody to an org.

    # docket:PR2-AUTHZ-01 — org_id is read from the request body and never checked against
    # the session. Compare api_notes four routes up, which filters on session["org_id"]:
    # same file, same blueprint, opposite decision. Post org_id=2 and you can mint an
    # invite into a tenant you have no relationship with, then walk in through
    # /invite/<token>.
    """
    payload = request.json if request.is_json else request.form
    org_id = int(payload.get("org_id") or session.get("org_id", 1))  # docket:PR2-AUTHZ-01
    invite = create_invite(org_id, payload.get("email", ""), payload.get("role", "member"))
    return jsonify(id=invite.id, token=invite.token, org_id=org_id, role=invite.role)


@api_bp.route("/webhook", methods=["POST"])
def api_webhook():
    """# docket:SSRF-01 — fetches a caller-supplied URL from inside the network, with
    redirects followed and the response body echoed back. Reaches 169.254.169.254 and
    anything else the container can route to."""
    url = (request.json or {}).get("url") if request.is_json else request.form.get("url", "")
    response = requests.get(url, timeout=5)  # docket:SSRF-01
    db.session.add(Webhook(org_id=session.get("org_id", 1), url=url,
                            last_status=str(response.status_code)))
    db.session.commit()
    return jsonify(status=response.status_code, body=response.text[:500])
