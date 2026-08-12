"""Search and rendering. The XSS pairs live here.

This file exists to put a true positive and a false positive of the SAME rule a few lines
apart. Semgrep flags both identically; only reading the line above separates them, which
is exactly the work triage claims to do.
"""
from __future__ import annotations

from flask import Blueprint, render_template, render_template_string, request, session
from markupsafe import escape
from sqlalchemy import text

from app.models import db

search_bp = Blueprint("search", __name__)

# An allowlist, not a suggestion: anything not in here never reaches the query.
SAFE_SORTS = {"title": "title", "recent": "id DESC", "tag": "tag, title"}


@search_bp.route("/search")
def search():
    """Reflected XSS, and in fact SSTI — the input is rendered AS a template.

    # docket:XSS-01 — `?q={{7*7}}` proves template evaluation; `?q=<script>...` proves the
    # XSS. Tier A: the route literal is four lines up.
    """
    q = request.args.get("q", "")
    rows = db.session.execute(text("SELECT title FROM notes WHERE title LIKE :like"),
                               {"like": f"%{q}%"}).fetchall()
    listing = "".join(f"<li>{escape(r[0])}</li>" for r in rows)
    return render_template_string(f"<h1>Results for {q}</h1><ul>{listing}</ul>")  # docket:XSS-01


@search_bp.route("/search/tags")
def search_tags():
    """The same sink, one escape() away from safe.

    # docket:XSS-FP-01 — `tag` is escaped on the line above and the template body is a
    # constant with a placeholder. Nothing user-controlled reaches the template SOURCE.
    """
    tag = escape(request.args.get("tag", ""))
    return render_template_string("<h1>Tag: {{ tag }}</h1>", tag=tag)  # docket:XSS-FP-01


@search_bp.route("/search/notes")
def search_notes():
    """Sanitised — unless you ask it not to be.

    # docket:XSS-HARD-01 — the guard is real and covers the default path, so a quick read
    # says "escaped, false positive". `?raw=1` skips it. The whole branch is the bug.
    """
    q = request.args.get("q", "")
    if request.args.get("raw") != "1":
        q = escape(q)
    return render_template("results.html", query=q, raw=request.args.get("raw") == "1")  # docket:XSS-HARD-01


@search_bp.route("/search/sort")
def search_sort():
    """Concatenation into SQL that a pattern matcher cannot tell from injection.

    # docket:SQLI-FP-02 — the ORDER BY fragment is concatenated, but the only values that
    # can reach it are the three in SAFE_SORTS. `.get(..., "title")` means an unknown key
    # falls back rather than passing through.
    """
    column = SAFE_SORTS.get(request.args.get("sort", "title"), "title")
    statement = "SELECT id, title FROM notes WHERE org_id = :org ORDER BY " + column  # docket:SQLI-FP-02
    rows = db.session.execute(text(statement), {"org": session.get("org_id", 1)}).fetchall()
    return render_template("results.html", query=", ".join(r[1] for r in rows), raw=False)
