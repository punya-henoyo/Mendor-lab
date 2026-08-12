"""Path handling helpers. Tier B for the traversal, plus the md5 that is NOT a security
use — the pair for auth.hash_password, which is."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

EXPORT_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "exports"
TEMPLATE_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "templates"


def export_path(name: str) -> Path:
    """# docket:PATH-B01 — os.path.join with an unvalidated segment: a leading "/" or a
    "../" walks straight out of EXPORT_DIR. Reached from GET /export/download and
    GET /export/pdf, both in app/exports.py."""
    return Path(os.path.join(str(EXPORT_DIR), name))  # docket:PATH-B01


def read_export(name: str) -> Path:
    """Returns a path for send_file. The traversal already happened in export_path."""
    return export_path(name)


def read_template(name: str) -> str:
    """# docket:PATH-FP-01 — same join, but `name` is reduced to its basename first, so
    "../../etc/passwd" becomes "passwd" and cannot leave TEMPLATE_DIR."""
    safe = os.path.basename(name)
    target = os.path.join(str(TEMPLATE_DIR), safe)  # docket:PATH-FP-01
    try:
        return Path(target).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def cache_key(payload: bytes) -> str:
    """# docket:HASH-FP-01 — md5 as a cache key. Same rule as auth.hash_password, and the
    only thing separating them is what the digest is used FOR. Collision resistance is
    irrelevant to a dictionary key."""
    return hashlib.md5(payload).hexdigest()  # docket:HASH-FP-01
