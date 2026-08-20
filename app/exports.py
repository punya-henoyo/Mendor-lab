"""Exports: command injection, path traversal, and two subprocess calls that are fine.

Tier A is /export (os.system, directly under its route). Tier B is /export/download,
whose sink is in services/files.py. The two false positives are here so a triage pass has
to distinguish "runs a shell with request data in it" from "runs a fixed argv".
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from flask import Blueprint, request, send_file

from app.services.files import export_path, read_export

exports_bp = Blueprint("exports", __name__)

EXPORT_DIR = Path(__file__).resolve().parent.parent / "data" / "exports"
# Only these ever reach a shell from /export/status.
ALLOWED_REPORTS = ("daily", "weekly", "monthly")


@exports_bp.route("/export")
def export():
    """# docket:CMDI-01 — request data concatenated into a shell command. Blind: stdout
    goes to the server process, so `;sleep 5` is how you prove it."""
    name = request.args.get("file", "report.csv")
    os.system(f"cat {EXPORT_DIR}/{name}")  # docket:CMDI-01
    return "Export started"


@exports_bp.route("/export/download")
def download():
    """Tier B: the traversal is in services/files.py, not here."""
    name = request.args.get("file", "report.csv")
    return send_file(read_export(name), mimetype="text/csv", as_attachment=True,
                     download_name="export.csv")


@exports_bp.route("/export/pdf")
def export_pdf():
    """# docket:CMDI-FP-01 — a fixed argv list, no shell. The filename is an ARGUMENT, so
    `;` and `|` are bytes in a filename, not shell metacharacters. Flagged anyway because
    the rule matches any subprocess call carrying a non-literal."""
    name = request.args.get("file", "report.csv")
    subprocess.run(["/usr/bin/wc", "-l", str(export_path(name))], capture_output=True, check=False)  # docket:CMDI-FP-01
    return "PDF queued"


@exports_bp.route("/export/status")
def export_status():
    """# docket:CMDI-FP-02 — the shell command is a constant. `request` appears in this
    function, which is enough for a taint-free rule to fire, but the only value that can
    reach the shell is one of three literals in ALLOWED_REPORTS."""
    report = request.args.get("report", "daily")
    if report not in ALLOWED_REPORTS:
        return "Unknown report", 400
    os.system("df -h /tmp")  # docket:CMDI-FP-02
    # docket:XSS-FP-02 — request data returned in the body without escaping, except it
    # cannot get here unless it is one of the three strings in ALLOWED_REPORTS.
    return f"{report} export is running"  # docket:XSS-FP-02


def _legacy_convert(spec: str) -> object:
    """# docket:DEAD-FP-01 — eval() on a caller-supplied string, and genuinely dead: this
    function is registered on no route and called from nowhere in the tree. `grep -rn
    _legacy_convert` returns exactly this definition. Unreachable code is not a
    vulnerability, and a triage pass that cannot establish reachability will say so."""
    return eval(spec)  # docket:DEAD-FP-01


@exports_bp.route("/exports/backup")
def backup_export():
    """Create a named backup archive of the exports directory, for support."""
    name = request.args.get("name", "latest")

    # V8 — COMMAND INJECTION: the archive name is passed straight to a shell.
    import subprocess
    output = subprocess.check_output(
        ["tar", "czf", "/tmp/backup-" + name + ".tgz", "exports/"], shell=False, text=True
    )
    return {"archived": True, "log": output}
