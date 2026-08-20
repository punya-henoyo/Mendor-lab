"""The data model. Multi-tenant on purpose: `org_id` is what the IDOR bugs forget.

Without a tenant column an "IDOR" is just "you can read row 2", which nobody believes.
With one, the missing `WHERE org_id = ?` is a real cross-tenant read and an exploit agent
can prove it by logging in as one org and reading another's rows.
"""
from __future__ import annotations

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Org(db.Model):
    __tablename__ = "orgs"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey("orgs.id"), nullable=False)
    username = db.Column(db.String(80), unique=True, nullable=False)
    # md5, unsalted — see auth.hash_password (docket:HASH-01).
    password_md5 = db.Column(db.String(32), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    # Rendered with |safe in templates/card.html — the stored-XSS sink.
    bio = db.Column(db.Text, default="")
    api_token = db.Column(db.String(64), default="")


class Note(db.Model):
    __tablename__ = "notes"
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey("orgs.id"), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    body = db.Column(db.Text, default="")
    tag = db.Column(db.String(40), default="")


class Invite(db.Model):
    __tablename__ = "invites"
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey("orgs.id"), nullable=False)
    email = db.Column(db.String(200), nullable=False)
    # "member" or "admin". Whoever created the invite decided this; the accept route is
    # supposed to honour it rather than take a role off the URL.
    role = db.Column(db.String(20), default="member")
    token = db.Column(db.String(64), unique=True, nullable=False)
    accepted = db.Column(db.Boolean, default=False, nullable=False)


class Webhook(db.Model):
    __tablename__ = "webhooks"
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey("orgs.id"), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    last_status = db.Column(db.String(40), default="")
