"""⚠️  INTENTIONALLY VULNERABLE — never deploy, never expose beyond loopback.

mendor-lab is a benchmark target for docket. It is not a demo app: every planted issue
carries a `# docket:<ID>` marker and a matching row in EXPECTED.yaml, so a scan can be
scored instead of admired.

The app factory is where the Tier C correlation trap is set. `static/correlate.py` pairs a
sink to a route by finding the nearest quoted route literal ABOVE the flagged line in the
same file. A blueprint's real path is `url_prefix + rule`, and only the rule is written in
the file — so for anything registered here with a prefix, the literal correlate finds is
wrong by construction. Where that wrong literal also happens to be a real top-level route
(the search and export paths exist at both the root and under the API prefix), correlate
will not fail
loudly; it will confidently pair the sink with the wrong endpoint. That is the point.
"""
from __future__ import annotations

import os

from flask import Flask, render_template

from app.models import db

# docket:SESSION-01 — hardcoded session key, committed to the repo. Anyone with the source
# can forge a session cookie for any user, including the admin.
SECRET_KEY = "mendor-lab-dev-secret-do-not-change"  # docket:SESSION-01


def create_app() -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder=None)
    app.config.update(
        SECRET_KEY=SECRET_KEY,
        # docket:SESSION-02 — the session cookie is readable by JavaScript and sent
        # cross-site. Turns any XSS on this host into full session theft.
        SESSION_COOKIE_HTTPONLY=False,  # docket:SESSION-02
        SESSION_COOKIE_SAMESITE=None,
        SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///mendor.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
    )
    db.init_app(app)

    from app.admin import admin_bp
    from app.api.v1 import api_bp
    from app.auth import auth_bp
    from app.exports import exports_bp
    from app.profiles import profiles_bp
    from app.search import search_bp
    from app.billing import billing_bp
    from app.coupons import coupons_bp
    from app.tickets import tickets_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(profiles_bp)
    app.register_blueprint(search_bp)
    app.register_blueprint(exports_bp)
    app.register_blueprint(billing_bp)
    app.register_blueprint(coupons_bp)
    app.register_blueprint(tickets_bp)
    # Tier C: the file writes only the rule; the served path carries the prefix too.
    app.register_blueprint(admin_bp, url_prefix="/admin")
    # Tier C, the nastier half: this blueprint's rules COLLIDE with real top-level routes.
    app.register_blueprint(api_bp, url_prefix="/api/v1")

    @app.route("/")
    def index():
        """An index that links every route on purpose.

        docket's discovery crawls HTML: links give it paths and query parameters, forms
        give it methods and field names. A real app has a nav; this one has an exhaustive
        one, because an undiscovered endpoint is an untested endpoint and the benchmark
        would silently score correlation on half a surface.
        """
        return render_template("index.html")

    return app
