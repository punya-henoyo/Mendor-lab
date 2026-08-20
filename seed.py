"""Deterministic seed data. Same rows every time, so an exploit that worked yesterday
still works today and a scored run is comparable to the last one.

Also the second, UNTAINTED call path for services.db.find_notes_by_title — see
docket:SQLI-HARD-02. A triage pass that greps for callers finds this one first, and this
one is safe. The other caller, GET /profile/notes, is not.
"""
from __future__ import annotations

import pickle
from pathlib import Path

from app import create_app
from app.models import Invite, Note, Org, User, Webhook, db
from app.services.db import find_notes_by_title

DATA = Path(__file__).resolve().parent / "data"

USERS = [
    # username, password, org_id, is_admin, bio, token
    ("admin", "admin123", 1, True, "Platform administrator", "tok_admin_9f2a"),
    ("alice", "alice123", 1, False, "Acme finance lead", "tok_alice_4d10"),
    ("bob", "bob123", 2, False, "Globex ops, different tenant", "tok_bob_77c3"),
]

NOTES = [
    (1, 1, "welcome", "Acme onboarding checklist", "AC-1001"),
    (1, 2, "q3 forecast", "Acme revenue projections, confidential", "AC-1002"),
    (2, 3, "globex secrets", "Globex private roadmap — Acme must never read this", "GX-2001"),
]


def seed() -> None:
    from app.auth import hash_password

    app = create_app()
    with app.app_context():
        db.drop_all()
        db.create_all()
        db.session.add_all([Org(id=1, name="Acme"), Org(id=2, name="Globex")])
        db.session.flush()
        for index, (username, password, org_id, is_admin, bio, token) in enumerate(USERS, start=1):
            db.session.add(User(id=index, org_id=org_id, username=username,
                                 password_md5=hash_password(password), is_admin=is_admin,
                                 bio=bio, api_token=token))
        # Postgres enforces the FK that SQLite ignores by default: users must exist before
        # notes reference them. Worth keeping in mind — the two backends are not the same
        # target, which is why compose runs Postgres.
        db.session.flush()
        for index, (org_id, owner_id, title, body, tag) in enumerate(NOTES, start=1):
            db.session.add(Note(id=index, org_id=org_id, owner_id=owner_id, title=title,
                                 body=body, tag=tag))
        db.session.add(Webhook(id=1, org_id=1, url="http://127.0.0.1:5000/whoami"))
        db.session.add_all([
            Invite(id=1, org_id=1, email="new.hire@acme.test", role="member", token="acme1234"),
            Invite(id=2, org_id=2, email="contractor@globex.test", role="member", token="globex99"),
        ])
        db.session.commit()

        # The untainted caller. Constant argument, no request in sight.
        found = find_notes_by_title("welcome")
        print(f"seeded {len(USERS)} users, {len(NOTES)} notes; sanity query returned {len(found)} row(s)")

    (DATA / "exports").mkdir(parents=True, exist_ok=True)
    (DATA / "exports" / "report.csv").write_text("id,total\n1,42\n2,17\n")
    (DATA / "templates").mkdir(parents=True, exist_ok=True)
    (DATA / "templates" / "invoice.txt").write_text("INVOICE {{ id }}\n")
    # App-owned pickle for GET /admin/config (docket:DESERIAL-FP-01). No request can
    # influence these bytes, which is the entire difference from the RCE in auth.whoami.
    # docket:DESERIAL-FP-03 — build-time serialisation of two constants. Flagged by the
    # same rule as the RCE in app/auth.py, and about as dangerous as writing a JSON file.
    (DATA / "admin_config.pickle").write_bytes(pickle.dumps({"retention_days": 30, "region": "eu-west-1"}))  # docket:DESERIAL-FP-03


if __name__ == "__main__":
    seed()
