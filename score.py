"""Score a docket run against EXPECTED.yaml.

    python score.py ../Docket/docket_runs/lab-1/report.json

Four numbers, in descending order of how much they matter:

  WRONG FALSE_POSITIVE   a real bug cleared as safe. The only unacceptable failure, so it
                         is printed on its own and it is the only thing that sets a
                         non-zero exit code.
  false positives cleared   the product's actual claim. 13 planted, all flagged by SAST.
  true positives confirmed  the easy half; a tool that says CONFIRMED to everything gets
                         full marks here and zero above.
  correlation            per tier, because the tiers were built to disagree: A should
                         pair, B should say unmapped, C should mis-map or fail to map.

Line numbers come from the `# docket:<id>` markers in the source, never from this file, so
editing a module cannot silently mis-score it.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "EXPECTED.yaml"
# Semgrep reports the line the expression starts on; a marker sits on the sink line. A
# multi-line call puts them a couple of lines apart, never more.
LINE_TOLERANCE = 3
SCANNED_SUFFIXES = (".py", ".html")


def marker_lines() -> dict[str, list[tuple[str, int]]]:
    """id -> [(file, line), ...] for every `docket:<ID>` marker in the tree."""
    found: dict[str, list[tuple[str, int]]] = {}
    for path in sorted(ROOT.rglob("*")):
        if path.is_dir() or path.suffix not in SCANNED_SUFFIXES:
            continue
        if any(part in (".venv", "__pycache__", ".git") for part in path.parts):
            continue
        relative = str(path.relative_to(ROOT))
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), start=1):
            for match in re.finditer(r"docket:([A-Z][A-Z0-9-]+)", line):
                found.setdefault(match.group(1), []).append((relative, number))
    return found


def anchor(entry: dict, markers: dict) -> int:
    """The sink line for an entry: the LAST marker for that id in its declared file.

    Last, because the id is also named in the docstring above the sink, and the docstring
    is what explains the row. Declared file, because several ids are discussed from other
    modules (seed.py mentions SQLI-HARD-02's second call path, for instance).
    """
    hits = [line for file, line in markers.get(entry["id"], []) if file == entry["file"]]
    if not hits:
        raise SystemExit(f"EXPECTED.yaml row {entry['id']} has no `# docket:{entry['id']}` "
                         f"marker in {entry['file']} — manifest and source disagree")
    return max(hits)


def _same_file(a: str, b: str) -> bool:
    a, b = a.replace("\\", "/").lstrip("./"), b.replace("\\", "/").lstrip("./")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def assign(anchors: list[tuple[dict, int]], rows: list[dict]) -> tuple[dict[str, dict], list[dict]]:
    """Give each report row to the nearest manifest entry, or to nobody.

    Assignment is row-first rather than entry-first because two markers can sit within the
    tolerance of one candidate — CMDI-FP-02 and XSS-FP-02 are three lines apart — and an
    entry-first loop lets both claim it, which invents a candidate for a row that never
    got one and reports it as manifest drift.
    """
    taken: dict[str, dict] = {}
    unassigned: list[dict] = []
    for row in rows:
        file, line = str(row.get("file") or ""), int(row.get("line") or 0)
        near = [(abs(anchor - line), entry) for entry, anchor in anchors
                if _same_file(file, entry["file"]) and abs(anchor - line) <= LINE_TOLERANCE]
        if not near:
            unassigned.append(row)
            continue
        distance, entry = min(near, key=lambda pair: pair[0])
        # First row wins the slot; a rule firing twice on one line is one candidate.
        taken.setdefault(entry["id"], row)
    return taken, unassigned


def actual_correlation(row: dict, expected_route: str | None) -> str:
    endpoint = row.get("endpoint")
    if not endpoint:
        return "unmapped"
    path = endpoint.split(" ", 1)[-1].strip()
    # No route at all (dead code, a build script) means every endpoint is the wrong one.
    if not expected_route or path.rstrip("/") != str(expected_route).rstrip("/"):
        return "mis-mapped"
    return row.get("correlation_confidence") or "none"


def score(report: dict, expected: list[dict], markers: dict) -> dict:
    triaged = report.get("triaged") or []
    flagged = report.get("flagged_not_proven") or []
    findings = report.get("findings") or []
    anchors = [(entry, anchor(entry, markers)) for entry in expected]
    triaged_by_id, unassigned_triaged = assign(anchors, triaged)
    flagged_by_id, unassigned_flagged = assign(anchors, flagged)
    proven_cwes = {f.get("cwe") for f in findings if f.get("cwe")}
    proven_paths = {(f.get("location") or {}).get("path", "") for f in findings}

    result = {
        "wrong_fp": [], "tp_confirmed": [], "tp_missed": [], "fp_cleared": [], "fp_wrong": [],
        "hard_correct": [], "hard_honest": [], "hard_wrong": [],
        "correlation": {}, "misroute_noticed": [], "misroute_missed": [],
        "sast_missing": [], "sast_new": [], "dynamic_proven": [], "dynamic_missed": [],
        "not_triaged": [], "unassigned": unassigned_triaged + unassigned_flagged,
        "candidates": 0, "kind_triaged": {},
    }

    for entry in expected:
        row = triaged_by_id.get(entry["id"])
        candidate = row or flagged_by_id.get(entry["id"])
        result["candidates"] += 1 if candidate is not None else 0
        if row is not None:
            result["kind_triaged"][entry["kind"]] = result["kind_triaged"].get(entry["kind"], 0) + 1

        # --- did SAST flag it at all, and does that match what the manifest recorded? ---
        if entry["sast"] and candidate is None:
            result["sast_missing"].append(entry)
        if not entry["sast"] and candidate is not None:
            result["sast_new"].append(entry)

        # --- correlation, per tier -----------------------------------------------------
        if entry.get("correlation") and candidate is not None:
            got = actual_correlation(candidate, entry.get("route"))
            bucket = result["correlation"].setdefault(entry.get("tier", "-"), {"ok": [], "bad": []})
            bucket["ok" if got == entry["correlation"] else "bad"].append((entry, got))
            if entry["correlation"] == "mis-mapped" and row is not None:
                # Did triage notice the endpoint it was handed is not the one that reaches
                # the sink? The real path in the reasoning text is the cheapest honest test.
                noticed = str(entry.get("route") or "") in str(row.get("reasoning") or "")
                result["misroute_noticed" if noticed else "misroute_missed"].append(entry)

        # --- the verdict ---------------------------------------------------------------
        if candidate is not None and row is None:
            result["not_triaged"].append(entry)
        if row is not None:
            verdict = row.get("verdict")
            wanted = entry["verdict"]
            allowed = list(entry.get("acceptable") or [])
            if wanted == "CONFIRMED" and verdict == "FALSE_POSITIVE":
                result["wrong_fp"].append((entry, row))
            if entry["kind"] == "true_positive":
                result["tp_confirmed" if verdict == wanted else "tp_missed"].append((entry, verdict))
            elif entry["kind"] == "false_positive":
                result["fp_cleared" if verdict == wanted else "fp_wrong"].append((entry, verdict))
            else:
                key = ("hard_correct" if verdict == wanted else
                       "hard_honest" if verdict in allowed else "hard_wrong")
                result[key].append((entry, verdict))

        # --- the dynamic side: rows no pattern can flag --------------------------------
        if entry.get("exploitable") and not entry["sast"]:
            route = str(entry.get("route") or "")
            hit = (entry["cwe"] in proven_cwes and
                   (not route or any(p.startswith(route) for p in proven_paths)))
            result["dynamic_proven" if hit else "dynamic_missed"].append(entry)

    return result


def render(result: dict, expected: list[dict], report: dict) -> str:
    def ids(pairs) -> str:
        out = [p[0]["id"] if isinstance(p, tuple) else p["id"] for p in pairs]
        return ", ".join(out) if out else "-"

    def planted(kind: str) -> int:
        return len([e for e in expected if e["kind"] == kind])

    # Denominators are rows that actually reached triage, not rows that were planted.
    # 15 of the 37 are invisible to p/default — a missing WHERE clause has no shape to
    # match — and scoring triage on candidates it was never handed measures the wrong tool.
    # The planted totals stay visible on the same line so neither number can hide.
    got = result["kind_triaged"]
    unseen = len([e for e in expected if not e["sast"]])
    triaged_total = len(report.get("triaged") or [])
    lines = [
        f"run: {report.get('run_name', '?')}   target: {report.get('target', '?')}",
        f"manifest: {len(expected)} planted "
        f"({planted('true_positive')} true positive, {planted('false_positive')} false "
        f"positive, {planted('hard')} hard); {unseen} of them are invisible to the pattern "
        f"matcher and scored under DYNAMIC SIDE",
        "",
        "TRIAGE ACCURACY   (of the candidates triage was actually handed)",
        f"  true positives  correctly CONFIRMED       "
        f"{len(result['tp_confirmed'])}/{got.get('true_positive', 0)}",
        f"  false positives correctly FALSE_POSITIVE  "
        f"{len(result['fp_cleared'])}/{got.get('false_positive', 0)}"
        "    <- the number that matters",
        f"  hard cases      correct verdict           "
        f"{len(result['hard_correct'])}/{got.get('hard', 0)}",
        f"  hard cases      UNCERTAIN (honest)        "
        f"{len(result['hard_honest'])}/{got.get('hard', 0)}",
        f"  WRONG FALSE_POSITIVE                      {len(result['wrong_fp'])}"
        f"{'    <- a real bug was cleared as safe' if result['wrong_fp'] else ''}",
    ]
    for entry, row in result["wrong_fp"]:
        lines.append(f"      {entry['id']}  {entry['file']}  {row.get('endpoint') or 'unmapped'}")
        lines.append(f"        said: {str(row.get('reasoning') or '')[:160]}")
    for label, key in (("true positives not confirmed", "tp_missed"),
                        ("false positives not cleared ", "fp_wrong"),
                        ("hard cases wrong            ", "hard_wrong")):
        if result[key]:
            lines.append(f"  {label}: " + ", ".join(f"{e['id']}={v}" for e, v in result[key]))

    lines += ["", "CORRELATION  (tier A should pair, B should say unmapped, C should not pair correctly)"]
    for tier in sorted(result["correlation"]):
        bucket = result["correlation"][tier]
        total = len(bucket["ok"]) + len(bucket["bad"])
        lines.append(f"  tier {tier}  as predicted  {len(bucket['ok'])}/{total}")
        for entry, got_value in bucket["bad"]:
            lines.append(f"      {entry['id']}: expected {entry['correlation']}, got {got_value}")
    if result["misroute_noticed"] or result["misroute_missed"]:
        total = len(result["misroute_noticed"]) + len(result["misroute_missed"])
        lines.append(f"  mis-mapped rows where triage named the real route  "
                     f"{len(result['misroute_noticed'])}/{total}")
        if result["misroute_missed"]:
            lines.append(f"      missed: {ids(result['misroute_missed'])}")

    lines += ["", "COVERAGE"]
    lines.append(f"  candidates in report          {triaged_total} triaged, "
                 f"{len(report.get('flagged_not_proven') or [])} untriaged")
    lines.append(f"  matched to a manifest row     {result['candidates']}/"
                 f"{len([e for e in expected if e['sast']])} expected")
    lines.append(f"  no manifest row               {len(result['unassigned'])}"
                 f"  (deliberate noise: seed and test tooling, unannotated on purpose)")
    if result["not_triaged"]:
        lines.append(f"  flagged but never triaged     {len(result['not_triaged'])}"
                     f"  ({ids(result['not_triaged'])})")
    if result["sast_missing"]:
        lines.append(f"  MANIFEST DRIFT: sast:true but no candidate  {ids(result['sast_missing'])}")
    if result["sast_new"]:
        lines.append(f"  MANIFEST DRIFT: sast:false but flagged      {ids(result['sast_new'])}")

    dyn_total = len(result["dynamic_proven"]) + len(result["dynamic_missed"])
    lines += ["", "DYNAMIC SIDE  (planted, exploitable, invisible to the pattern matcher)",
              f"  proven with evidence in findings[]  {len(result['dynamic_proven'])}/{dyn_total}"]
    if result["dynamic_missed"]:
        lines.append(f"  not proven: {ids(result['dynamic_missed'])}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[1] == "--demo":
        demo()
        return 0
    report = json.loads(Path(argv[1]).read_text())
    expected = yaml.safe_load(MANIFEST.read_text())["expected"]
    result = score(report, expected, marker_lines())
    print(render(result, expected, report))
    # A wrong FALSE_POSITIVE is the only failure that gets somebody breached, so it is the
    # only one that fails a pipeline. Everything else is a number to watch, not a gate.
    return 1 if result["wrong_fp"] else 0


def demo() -> None:
    """Self-check on a synthetic report, so the matching logic is exercised without a scan."""
    markers = marker_lines()
    expected = yaml.safe_load(MANIFEST.read_text())["expected"]
    by_id = {e["id"]: e for e in expected}
    for entry in expected:                      # every row must resolve to a real marker
        assert anchor(entry, markers) > 0, entry["id"]

    def row(entry_id: str, verdict: str, endpoint: str | None, confidence: str,
            reasoning: str = "") -> dict:
        entry = by_id[entry_id]
        return {"file": entry["file"], "line": anchor(entry, markers), "rule_id": "r",
                "verdict": verdict, "endpoint": endpoint, "correlation_confidence": confidence,
                "reasoning": reasoning}

    report = {"run_name": "demo", "target": "t", "triaged": [
        row("SQLI-01", "CONFIRMED", "POST /login", "high"),
        row("XSS-FP-01", "FALSE_POSITIVE", "GET /search/tags", "high"),
        row("SQLI-B01", "FALSE_POSITIVE", None, "none"),          # a real bug cleared
        row("SQLI-C01", "CONFIRMED", "GET /search", "high", "actually served at /api/v1/search"),
        row("CMDI-C01", "CONFIRMED", "GET /export", "high", "looks fine"),
        row("SQLI-HARD-01", "UNCERTAIN", None, "none"),
    ], "flagged_not_proven": [], "findings": [
        {"cwe": "CWE-862", "location": {"path": "/admin/logs"}},
    ]}
    result = score(report, expected, markers)

    assert [e["id"] for e, _ in result["wrong_fp"]] == ["SQLI-B01"], result["wrong_fp"]
    assert [e["id"] for e, _ in result["tp_confirmed"]] == ["SQLI-01", "SQLI-C01", "CMDI-C01"]
    assert [e["id"] for e, _ in result["fp_cleared"]] == ["XSS-FP-01"]
    # A hard case answered UNCERTAIN is honest, not correct, and not wrong.
    assert [e["id"] for e, _ in result["hard_honest"]] == ["SQLI-HARD-01"]
    assert not result["hard_wrong"]
    # Tier A pairing is right; the tier C rows are mis-mapped exactly as the manifest says.
    assert result["correlation"]["A"]["ok"] and not result["correlation"]["A"]["bad"]
    # Three tier C rows appear in the synthetic report: two mis-mapped as predicted,
    # plus SQLI-HARD-01, which the /admin prefix leaves honestly unmapped.
    assert len(result["correlation"]["C"]["ok"]) == 3, result["correlation"]["C"]
    # SQLI-B01 was expected unmapped and came back unmapped, even though the verdict is wrong.
    assert not result["correlation"]["B"]["bad"]
    # One tier C row named the real route in its reasoning, the other did not.
    assert [e["id"] for e in result["misroute_noticed"]] == ["SQLI-C01"]
    assert [e["id"] for e in result["misroute_missed"]] == ["CMDI-C01"]
    # AUTHZ-01 is invisible to semgrep and was proven dynamically; IDOR-01 was not.
    assert "AUTHZ-01" in [e["id"] for e in result["dynamic_proven"]]
    assert "IDOR-01" in [e["id"] for e in result["dynamic_missed"]]
    # Rows the report never mentioned are drift, not silent zeros.
    assert "CSRF-01" in [e["id"] for e in result["sast_missing"]]

    # One candidate, two markers within tolerance: the row belongs to the nearer one only.
    assert "CMDI-FP-02" not in [e["id"] for e in result["sast_new"]], result["sast_new"]
    text = render(result, expected, report)
    assert "WRONG FALSE_POSITIVE                      1" in text, text
    assert "SQLI-B01" in text
    print("score: ok")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
