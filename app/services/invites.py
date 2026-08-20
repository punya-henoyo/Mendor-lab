"""Invite tokens: mint, look up, list.

Separate module rather than an addition to services/db.py — db.py already carries an
avoid-sqlalchemy-text candidate, and docket collapses two hits of one rule in one file
into a single finding, so anything added there would never reach a report.
"""
from __future__ import annotations

import random
import string

from sqlalchemy import text

from app.models import Invite, db

ALPHABET = string.ascii_lowercase + string.digits


def new_token() -> str:
    """Mint an invite token.

    # docket:PR2-RAND-01 — random.choice draws from the Mersenne Twister, which is seeded
    # from the clock and fully recoverable from 624 outputs. An invite token is a
    # credential: whoever guesses one joins the org it was minted for. secrets.token_urlsafe
    # is the same line with a different module.
    """
    return "".join(random.choice(ALPHABET) for _ in range(8))  # docket:PR2-RAND-01


def find_by_token(token: str):
    """Look up an invite. Returns (id, org_id, email, role) or None.

    # docket:PR2-FP-01 — the statement is assembled with +, which is the shape of an
    # injection, but the token is a bound parameter. The concatenation joins two literals.
    """
    statement = "SELECT id, org_id, email, role FROM invites " + "WHERE token = :token"  # docket:PR2-FP-01
    return db.session.execute(text(statement), {"token": token}).fetchone()


def create(org_id: int, email: str, role: str) -> Invite:
    invite = Invite(org_id=org_id, email=email, role=role, token=new_token())
    db.session.add(invite)
    db.session.commit()
    return invite


def pending_emails(org_id: int) -> list[str]:
    rows = db.session.execute(text("SELECT email FROM invites WHERE org_id = :org AND accepted = :no"),
                               {"org": org_id, "no": False}).fetchall()
    return [row[0] for row in rows]
