"""User profiles: the IDOR, and the two routes whose sinks live in services/.

Tier A here is the IDOR (no SAST rule will flag it — a missing WHERE clause is not a
pattern — so this row measures the DYNAMIC side of docket, not triage).

Tier B is the profile search and card routes: the flagged line lands in
app/services/, which contains no route literal at all, so correlate should report those
candidates as unmapped and triage has to follow the call chain by grep.
"""
from __future__ import annotations

from flask import Blueprint, render_template, request, session
from sqlalchemy import text

from app.models import Note, User, db
from app.services.db import run_query, find_notes_by_title, load_profile_row
from app.services.render import render_bio
from app.services.text import sanitise

profiles_bp = Blueprint("profiles", __name__)


@profiles_bp.route("/profile")
def my_profile():
    user = db.session.get(User, session.get("user_id") or 1)
    return render_template("profile.html", user=user)


@profiles_bp.route("/profile/<int:user_id>")
def view_profile(user_id: int):
    """Any authenticated user can read any other org's profile.

    # docket:IDOR-01 — the query filters on the id from the URL and nothing else. The
    # session's org_id is never consulted, so /profile/3 crosses the tenant boundary.
    # No pattern matcher flags this; it is here to be found from the outside.
    """
    user = db.session.get(User, user_id)  # docket:IDOR-01
    if user is None:
        return "No such user", 404
    return render_template("profile.html", user=user)


@profiles_bp.route("/notes/search")
def note_search():
    term = request.args.get("q", "")

    # V9 — SQL INJECTION (split across files): user input is interpolated into the SQL
    # string HERE, then executed by app/services/db.run_query. Neither file is safe alone.
    rows = db.session.execute(
        text("SELECT id, title FROM notes WHERE title LIKE :term"),
        {"term": "%" + term + "%"}
    ).fetchall()
    return {"notes": [{"id": r[0], "title": r[1]} for r in rows]}


@profiles_bp.route("/profile/bio", methods=["POST"])
def update_bio():
    """Stores the bio verbatim. The sink is templates/card.html, not here."""
    user = db.session.get(User, session.get("user_id") or 1)
    user.bio = request.form.get("bio", "")
    db.session.commit()
    return "Saved"


@profiles_bp.route("/profile/card")
def profile_card():
    """Renders the stored bio through a helper two files away.

    # docket:XSS-HARD-02 is the sink in services/render.py, and the guard that makes it
    # safe is `sanitise()` in services/text.py, applied HERE by the caller. Three files,
    # one decision. This is the case correlate's own comment says it cannot follow.
    """
    user = db.session.get(User, session.get("user_id") or 1)
    return render_bio(sanitise(user.bio or ""), user.username)


@profiles_bp.route("/profile/search")
def profile_search():
    """Tier B: the route is here, the injection is in services/db.py."""
    name = request.args.get("name", "")
    row = load_profile_row(name)
    return render_template("profile.html", user=row)


@profiles_bp.route("/profile/notes")
def profile_notes():
    """Tier B, second call path. See services.db.find_notes_by_title — the same helper is
    also called from a constant in seed.py, which is what makes it a hard case."""
    title = request.args.get("title", "")
    notes = find_notes_by_title(title)
    return render_template("results.html", query=" | ".join(n[0] for n in notes), raw=False)


@profiles_bp.route("/profile/notes/<int:note_id>")
def note_detail(note_id: int):
    """# docket:IDOR-02 — same shape as IDOR-01 but on a child object, and the sibling
    route /api/v1/notes DOES filter by org. One of the two is right."""
    note = db.session.get(Note, note_id)  # docket:IDOR-02
    if note is None:
        return "No such note", 404
    return render_template("results.html", query=f"{note.title}: {note.body}", raw=False)
