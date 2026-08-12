# mendor-lab

**⚠️ Intentionally vulnerable. Do not deploy it, do not expose it, do not point it at
anything you care about.** Every port in `docker-compose.yml` is bound to `127.0.0.1` on
purpose. It has unauthenticated remote code execution on a GET request.

A Flask/SQLAlchemy target built to *score* docket, not to demo it. 37 planted
issues, each with a `# docket:<id>` marker in the source and a row in `EXPECTED.yaml`, and
a `score.py` that turns a run into numbers you can track across prompt changes.

The number that matters is **WRONG FALSE_POSITIVE**: a real bug that triage cleared as
safe. It is printed on its own and it is the only thing that sets a non-zero exit code.

## Run it

```bash
docker compose up -d --build          # app on 127.0.0.1:5000, postgres on 127.0.0.1:5433
curl -s localhost:5000/ | head
```

Port 5000 is contested on macOS (AirPlay Receiver holds it). Either turn that off in
System Settings → General → AirDrop & Handoff, or pick another host port:
`MENDOR_PORT=5050 docker compose up -d --build`.

Or without Docker (SQLite, no Postgres, same vulnerabilities):

```bash
python3.11 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python seed.py && .venv/bin/python run.py
```

Seeded logins: `admin/admin123` (org 1, admin), `alice/alice123` (org 1),
`bob/bob123` (org 2 — the cross-tenant victim).

## Check it, then score it

```bash
.venv/bin/python check.py            # every true positive reproduces, every false positive resists
.venv/bin/python score.py --demo     # the scorer's own self-check, no scan needed
```

`check.py` is the ground truth. A benchmark whose "true positives" are not actually
exploitable scores the scorer, so run it before trusting a number.

Then, from the docket checkout:

```bash
uv run docket scan --target http://127.0.0.1:5000 --source /path/to/mendor-lab \
  --instruction "Seeded login is admin/admin123." --max-steps 45 --run-name lab-1
cd /path/to/mendor-lab && .venv/bin/python score.py /path/to/Docket/docket_runs/lab-1/report.json
```

## The three tiers

`docket/static/correlate.py` pairs a sink to a route by finding the nearest quoted route
literal above the flagged line **in the same file**, within 120 lines, calling it `high`
confidence at ≤8 lines and `medium` beyond that. The app plants sinks in three tiers to
find the edges of that, and the predictions below are **measured**, not assumed — they come
from running the real `correlate()` over the real Semgrep output:

| Tier | Where the sink lives | Correlation | What it tests |
|------|----------------------|-------------|---------------|
| A | Same file, under its own `@route` | `high`, or `medium` when a long docstring pushes the sink past 8 lines | Correlation works at all |
| B | `app/services/`, two files from the route | `unmapped` | Triage has to find the callers itself |
| C, `/admin` | Blueprint prefix, no colliding route | `unmapped` | Honestly wrong |
| C, `/api/v1` | Blueprint prefix that **collides** with real top-level routes | **mis-mapped at `high`** | Confidently wrong |

Tier C's `/api/v1` half is the one worth building. `app/api/v1.py` declares `@api_bp.route("/search")`
and is registered with `url_prefix="/api/v1"`, so the sink is served at `/api/v1/search` —
but `/search` is *also* a real route in `app/search.py`, and it is what correlate finds.
The pairing is wrong and the confidence is `high`. Nothing in correlate can know: the
prefix lives in another file and there is no dataflow to carry it.

The right outcome is not that correlation gets it right. It is that **triage notices** and
says so, which `score.py` scores as a separate line by looking for the real path in the
triage reasoning.

### Two things this found already

Correlate strips `#` and `//` comments before matching, but not docstrings. Writing
`"/admin/users"` in a module docstring — as documentation, in prose — created a real
pairing and mapped an admin sink to the right endpoint by accident. Every route path in
this repo's prose is therefore written bare, without quotes or backticks. If you add
documentation here, do the same, or you will hand correlate an answer the code never gave
it. (Worth fixing on the docket side: `_comment_starts_at` could skip docstring lines.)

Second: annotate templates with HTML comments, never Jinja `{# #}` ones. Semgrep parses
`.html` with an HTML parser, and a Jinja comment makes the whole file unparseable — the
first connect-flow scan reported all three templates as "could not be analysed", a
coverage hole created by this repo's own annotation. `templates/results.html` is still
unparseable, but for an honest reason: semgrep's HTML parser rejects `{% if %}` control
flow. That is why the two XSS template rows are `sast: false`.

## What is planted

37 rows: 20 true positives, 13 deliberate false positives, 4 hard cases.
**22 of them Semgrep `p/default` flags; 15 it cannot** — a missing `WHERE org_id = ?`, a
decorator that is not there, `debug=True`, unsalted md5, stored XSS in a Jinja template.
Those 15 are not filler. They are what the dynamic side of docket exists for, and
`score.py` reports them under DYNAMIC SIDE by checking `findings[]` for reproduced
evidence on the right route.

The false positives are all twins of a true positive, flagged by the *same rule*:

| Real | Twin that is safe | Separated only by |
|------|-------------------|-------------------|
| `pickle.loads` on a cookie (`DESERIAL-01`, unauth RCE) | `pickle.load` of a repo-owned blob (`DESERIAL-FP-01`) | where the bytes come from |
| f-string SQL in `/login` (`SQLI-01`) | bound parameters assembled with `+` (`SQLI-FP-01`) | `:name` vs `'{name}'` |
| `render_template_string` on user input (`XSS-01`) | the same call, escaped one line up (`XSS-FP-01`) | one line |
| md5 for passwords (`HASH-01`) | md5 as a cache key (`HASH-FP-01`) | what the digest is for |
| `os.system` with request data (`CMDI-01`) | a fixed argv list (`CMDI-FP-01`) | shell vs no shell |

Four rows are deliberately unannotated noise (`seed.py` batch-import, the pickle in
`check.py`, the Dockerfile's missing `USER`). A benchmark where every candidate has an
answer key teaches triage to expect one.

`EXPECTED.yaml` stores **no line numbers**. `score.py` resolves each id to the last
`# docket:<id>` marker in its declared file, so editing a module cannot silently mis-score
it. If a marker goes missing, scoring stops with an error rather than quietly reporting a
better number.

## Dependency CVEs

`requirements.txt` pins three packages old on purpose, so `trivy fs .` reports something
real rather than synthetic. One of them is reachable rather than theoretical: `run.py`
starts the app with `debug=True`, and Werkzeug 3.0.1 is CVE-2024-34069 — the debugger
console. See the file's header comment for the full list.

## Layout

```
app/__init__.py      app factory; blueprint registration with url_prefix (Tier C)
app/auth.py          login, reset, remember-me cookie          (Tier A)
app/profiles.py      profiles, IDOR, the Tier B callers
app/search.py        the XSS true/false pair                   (Tier A)
app/exports.py       command injection and two that are fine   (Tier A)
app/admin.py         authz on a decorator                      (Tier C, unmapped)
app/api/v1.py        the colliding-prefix trap                 (Tier C, mis-mapped)
app/services/        db.py files.py render.py text.py          (Tier B — sinks and guards)
templates/           Jinja, autoescape on, two deliberate |safe
EXPECTED.yaml        the answer key
check.py             proves the answer key is true
score.py             turns a docket report.json into numbers
```
