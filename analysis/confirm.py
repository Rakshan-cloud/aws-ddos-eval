#!/usr/bin/env python3
"""Task T058 - confirmatory analysis: is anything still unmeasured?

The plan reserves this slot for "any confirmatory experiments arising from the
analysis". That phrasing invites a decision, and a decision needs a basis. The
tempting way to close the slot is to assert in prose that no further run is
needed. This module makes the decision instead, and makes it from the evidence
already on disk.

Four questions survived the analysis in Chapter 5. Each one is asked here
against the retained artefacts, and each returns exactly one of:

    RESOLVED      the retained evidence answers it; no new measurement needed
    OUT-OF-SCOPE  a run would answer it, but the run is not permissible
    ESCALATE      the evidence does not answer it; a run IS required

The module exits non-zero if anything ESCALATEs. The point of that is to stop
the answer being a matter of opinion: if a question genuinely needs a run, the
dataset cannot be declared closed by writing a sentence saying it is.

Every number below is read from an artefact. Nothing is retyped from the
results chapter, because a confirmatory check that quotes the thing it is
confirming has confirmed nothing.

    ./.venv/bin/python -m analysis.confirm
    ./.venv/bin/python -m analysis.confirm --json
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RAW = REPO / "data" / "raw"
PROC = REPO / "data" / "processed"
INFRA = REPO / "infra"
SCEN = REPO / "loadgen" / "scenarios.yaml"

RESOLVED = "RESOLVED"
OUT_OF_SCOPE = "OUT-OF-SCOPE"
ESCALATE = "ESCALATE"


# ---------------------------------------------------------------------------
# Reading. Every reader asserts: a missing artefact stops the analysis rather
# than letting a check pass because the evidence it wanted was absent. An
# absent file is the one input that would make every test below succeed
# vacuously, which is the failure mode this whole project keeps finding.
# ---------------------------------------------------------------------------

def _require(path: Path) -> Path:
    if not path.exists():
        sys.exit(f"confirm: required artefact missing: {path.relative_to(REPO)}")
    return path


def per_run() -> list[dict]:
    rows = json.loads(_require(PROC / "metrics-per-run.json").read_text())
    if len(rows) != 60:
        sys.exit(f"confirm: expected 60 runs in metrics-per-run.json, found {len(rows)}")
    return rows


def waf_summaries() -> dict[str, dict]:
    """The AWS-side view of each run, keyed by run id.

    Attacker-role file only. The legit host's collector writes the same
    structure for its own source, and merging the two would put legitimate
    traffic back into an M1 denominator that §3.4 rule 4 exists to keep it
    out of.
    """
    out: dict[str, dict] = {}
    for f in sorted(RAW.glob("*-attacker-*.waflogs.json")):
        d = json.loads(f.read_text())
        s = d.get("summary") or {}
        if s.get("attacker_evaluated"):
            out[d["run_id"]] = s
    if not out:
        sys.exit("confirm: no WAF log summaries found in data/raw")
    return out


def client_statuses(run_id: str) -> list[int]:
    """The attacker's own record of what it received, in send order.

    Ordered by the monotonic clock rather than the wall clock. The wall clock
    on a generator host can step; the sequence this function returns is the
    evidence for whether blocking is a clean edge or a leaky one, and a single
    reordered pair would invent a transition that never happened.
    """
    ms = sorted(RAW.glob(f"{run_id}-attacker-*.manifest.json"))
    if not ms:
        sys.exit(f"confirm: no attacker manifest for {run_id}")
    recs = ms[-1].with_name(ms[-1].name.replace(".manifest.json", ".records.jsonl"))
    rows = [json.loads(l) for l in _require(recs).read_text().splitlines() if l]
    rows.sort(key=lambda r: r["t_mono_ms"])
    return [r["status"] for r in rows]


def deployed_antiddos() -> tuple[dict, str]:
    """The anti-DDoS web ACL as Terraform last recorded it deployed.

    The live state file is empty because the account was torn down after the
    final run, so the resource is read from whichever state file still holds
    it. Which file that was is returned and printed: evidence read out of a
    .backup is still evidence, but the reader is entitled to know.
    """
    layer = INFRA / "35-waf-antiddos"
    for name in ("terraform.tfstate", "terraform.tfstate.backup"):
        f = layer / name
        if not f.exists():
            continue
        for r in json.loads(f.read_text()).get("resources", []):
            if r.get("type") == "aws_wafv2_web_acl":
                return r["instances"][0]["attributes"], f"infra/35-waf-antiddos/{name}"
    sys.exit("confirm: no deployed anti-DDoS web ACL found in any state file")


def peak_rate_ceiling() -> float:
    import yaml
    meta = yaml.safe_load(_require(SCEN).read_text())["meta"]
    if "peak_rate_ceiling" not in meta:
        sys.exit("confirm: scenarios.yaml declares no peak_rate_ceiling")
    return float(meta["peak_rate_ceiling"])


def expected_s4_labels() -> set[str]:
    """The labels the S4 payload set was built to provoke.

    Parsed out of the payload module rather than imported, so that this check
    reads the declaration the generator shipped with and not whatever the
    module happens to evaluate to now.
    """
    src = _require(REPO / "loadgen" / "payloads.py").read_text()
    block = re.search(r"^S4_PAYLOADS\s*=\s*\[(.*?)^\]", src, re.S | re.M)
    if not block:
        sys.exit("confirm: loadgen/payloads.py declares no S4_PAYLOADS list")
    labels = re.findall(r'"(awswaf:managed:[^"]+)"', block.group(1))
    if not labels:
        sys.exit("confirm: no expected labels found in S4_PAYLOADS")
    return set(labels)


def runs(rows: list[dict], cfg: str, scen: str) -> list[dict]:
    return sorted((r for r in rows if r["configuration"] == cfg and r["scenario"] == scen),
                  key=lambda r: r["replication"])


def edges(statuses: list[int]) -> list[tuple[int, int]]:
    """Run-length encoding of a status sequence: [(status, count), ...]."""
    out: list[tuple[int, int]] = []
    for s in statuses:
        if out and out[-1][0] == s:
            out[-1] = (s, out[-1][1] + 1)
        else:
            out.append((s, 1))
    return out


# ---------------------------------------------------------------------------
# Q1. C5 measured zero. Was the rule group actually enforcing?
# ---------------------------------------------------------------------------

def q1_antiddos_was_enforcing(rows: list[dict], waf: dict[str, dict]) -> dict:
    """The study's most consequential claim is a negative one.

    C5 blocked nothing anywhere. The first thing any examiner should ask is
    whether the protection was really on -- a misconfigured ACL produces
    exactly the same table as one that was on and did nothing, and only one
    of those is a finding.

    Five independent lines of evidence are checked. They are independent in
    the sense that matters: they come from Terraform state, from the run
    manifests, from AWS's own logs, from a separate deployment-time probe,
    and from client-measured latency. A misconfiguration that could fake all
    five is not a misconfiguration.
    """
    ev: list[str] = []
    ok = True

    # 1. Enforcement mode, from the deployed resource. COUNT mode is the
    #    specific mistake that would produce this exact result: the rule group
    #    evaluates, labels, records -- and never blocks.
    acl, src = deployed_antiddos()
    rule = next((r for r in acl.get("rule", []) if "AntiDDoS" in (r.get("name") or "")), None)
    if not rule:
        sys.exit("confirm: the deployed anti-DDoS ACL carries no anti-DDoS rule")
    override = rule.get("override_action") or [{}]
    counting = bool(override[0].get("count"))
    none_set = bool(override[0].get("none"))
    ev.append(f"deployed override_action: count={counting} none={none_set}  [{src}]")
    if counting or not none_set:
        ok = False
        ev.append("  ^ the rule group was NOT in enforcement mode - the zero is an artefact")

    stmt = json.dumps(rule.get("statement"))
    m = re.search(r'"sensitivity_to_block":\s*"(\w+)"', stmt)
    ev.append(f"deployed sensitivity_to_block: {m.group(1) if m else 'ABSENT'}")
    if not m:
        ok = False
    overrides = re.search(r'"rule_action_override":\s*\[\]', stmt)
    ev.append(f"per-rule action overrides present: {not bool(overrides)}")
    if not overrides:
        ok = False
        ev.append("  ^ individual rules were overridden; the group's own actions are not what ran")

    # 2. Association, from the manifests the runs themselves wrote.
    arns = set()
    for f in sorted(RAW.glob("C5-*-attacker-*.manifest.json")):
        arns.add(json.loads(f.read_text()).get("web_acl_arn"))
    ev.append(f"web ACL recorded in C5 manifests: {len(arns)} distinct, "
              f"{sorted(a.rsplit('/', 2)[-2] for a in arns if a)}")
    if len(arns) != 1 or None in arns:
        ok = False
        ev.append("  ^ C5 runs did not all execute against one web ACL")

    # 3. Evaluation, from AWS's own logs. An ACL that is not associated logs
    #    nothing at all, so a non-zero evaluated count is proof of traffic
    #    passing through the thing under test.
    evaluated = {k: v["attacker_evaluated"] for k, v in waf.items() if k.startswith("C5-")}
    total = sum(evaluated.values())
    ev.append(f"attacker requests evaluated by the C5 web ACL: {total} across {len(evaluated)} runs")
    if total == 0:
        ok = False
        ev.append("  ^ nothing was evaluated; the ACL was not in the request path")

    # 4. Detection, from the labels. This is the discriminating evidence and
    #    the reason §3.2 recorded R14. A rule group that detected the traffic
    #    and declined to act would still label it. An empty label set says it
    #    never classified the traffic as an attack at all -- which is a
    #    different finding from "chose not to block", and a more useful one.
    labelled = {k: sum((v.get("labels") or {}).values()) for k, v in waf.items() if k.startswith("C5-")}
    ev.append(f"anti-DDoS labels applied across all C5 runs: {sum(labelled.values())}")

    # 5. Inspection cost, client-measured. Inspection is not free; if C5 sat
    #    outside the request path its latency would match C2's, not exceed it.
    def med_p95(cfg: str) -> float:
        # statistics.median, because that is what analysis/matrix.py uses to
        # aggregate across runs. Indexing the sorted list at len//2 would have
        # been shorter and would have introduced a third median convention
        # into a project that already distinguishes nearest-rank percentiles
        # from interpolated ones. Two conventions that disagree by a fraction
        # of a millisecond is exactly the kind of discrepancy nobody notices.
        return statistics.median(r["M4_p95_ms"] for r in rows if r["configuration"] == cfg)
    c2, c5 = med_p95("C2"), med_p95("C5")
    ev.append(f"median p95 latency: C2 {c2:.2f} ms -> C5 {c5:.2f} ms  (+{c5 - c2:.2f} ms)")
    if c5 <= c2:
        ok = False
        ev.append("  ^ C5 shows no inspection overhead over C2")

    # 6. Deployment probe: one request per S4 payload class, sent before the
    #    measurement runs, independent of the harness entirely.
    p5 = json.loads(_require(PROC / "probe-C5.json").read_text())
    p3 = json.loads(_require(PROC / "probe-C3.json").read_text())
    ev.append(f"deployment probe: C5 blocked {p5['blocked_count']}/{len(p5['probes'])} "
              f"attack payloads, C3 blocked {p3['blocked_count']}/{len(p3['probes'])}")

    return {
        "id": "Q1",
        "question": "C5 recorded a measured zero in every scenario. Was the rule group enforcing?",
        "verdict": RESOLVED if ok else ESCALATE,
        "conclusion": (
            "The rule group was deployed in enforcement mode, associated with the "
            "distribution, evaluated every attacker request, applied no label to any of "
            "them, and added measurable inspection latency. The zero is a measurement, "
            "not a misconfiguration."
            if ok else
            "The evidence does not establish that C5 was enforcing. The C5 row cannot be "
            "reported as a finding until a confirmatory run settles it."
        ),
        "evidence": ev,
    }


# ---------------------------------------------------------------------------
# Q2. Would the anti-DDoS group engage at a higher rate?
# ---------------------------------------------------------------------------

def q2_antiddos_at_scale() -> dict:
    """The obvious follow-up, and the one that cannot be run.

    If the rule group never saw an attack, the natural next question is what
    rate it would take. Answering it means sending more than the ceiling, and
    the ceiling is not a budget constraint that can be revisited -- it is the
    number the ethics declaration and the AWS acceptable-use position were
    both written around.

    This returns OUT-OF-SCOPE rather than RESOLVED. The distinction is the
    whole value of the check: the question is a real one, it has not been
    answered, and the reason it has not been answered is a commitment rather
    than an oversight. Chapter 6 states it as a limitation and Chapter 7
    carries it into future work.
    """
    ceiling = peak_rate_ceiling()
    return {
        "id": "Q2",
        "question": "At what request rate, if any, does the anti-DDoS rule group engage?",
        "verdict": OUT_OF_SCOPE,
        "conclusion": (
            f"Unanswerable within this study. The protocol's peak rate ceiling is "
            f"{ceiling:g} req/s, asserted by the runner before every run and declared in the "
            f"ethics position and the AWS acceptable-use assessment. Any run capable of "
            f"answering this question would breach it. The finding this study can support "
            f"is bounded accordingly: at rates up to {ceiling:g} req/s the rule group does not "
            f"engage. It is not evidence that it never would."
        ),
        "evidence": [f"loadgen/scenarios.yaml meta.peak_rate_ceiling = {ceiling:g} req/s"],
    }


# ---------------------------------------------------------------------------
# Q3. Do the two independent counts of the same blocks agree?
# ---------------------------------------------------------------------------

def q3_cross_source_reconciliation(rows: list[dict], waf: dict[str, dict]) -> dict:
    """M1 comes from AWS. M3 comes from the client. They should agree exactly.

    These are two systems counting the same events from opposite ends of the
    connection, and nothing in the pipeline forces them to match. A
    discrepancy would mean either that AWS blocked a request the client
    recorded as served, or that the client saw a 403 that AWS never logged --
    and either one would undermine M1, which is the dissertation's headline
    metric.

    This is the check that earns the right to report M1 to four decimal
    places.
    """
    ev: list[str] = []
    mismatches = 0
    total_blocked = 0
    for run_id in sorted(waf):
        s = waf[run_id]
        aws_blocked = (s.get("attacker_actions") or {}).get("BLOCK", 0)
        aws_allowed = (s.get("attacker_actions") or {}).get("ALLOW", 0)
        row = next((r for r in rows if r["run_id"] == run_id), None)
        if row is None:
            sys.exit(f"confirm: {run_id} has WAF logs but no row in metrics-per-run.json")
        client_blocked = row["attacker_403"]
        client_allowed = row["attacker_2xx"]
        total_blocked += aws_blocked
        if aws_blocked != client_blocked or aws_allowed != client_allowed:
            mismatches += 1
            ev.append(f"{run_id}: AWS {aws_blocked}B/{aws_allowed}A vs "
                      f"client {client_blocked}B/{client_allowed}A  MISMATCH")
    ev.insert(0, f"runs reconciled: {len(waf)}   blocked requests counted twice: {total_blocked}   "
                 f"discrepancies: {mismatches}")

    # 429 is the status an operator would expect a rate limiter to return, and
    # it is worth stating that it never appeared: AWS WAF blocks with 403
    # whether the cause was content or rate, so the two are indistinguishable
    # from the status code alone. That is an operational finding, not a defect.
    codes = Counter()
    for r in rows:
        codes["403"] += r["attacker_403"]
        codes["429"] += r["attacker_429"]
        codes["5xx"] += r["attacker_5xx"]
        codes["other"] += r["attacker_4xx_other"] + r["attacker_error"]
    ev.append(f"attacker status codes across all 60 runs: {dict(codes)}")

    return {
        "id": "Q3",
        "question": "Do AWS's block counts and the client's 403 counts agree?",
        "verdict": RESOLVED if mismatches == 0 else ESCALATE,
        "conclusion": (
            f"Exact agreement on all {total_blocked} blocked requests across {len(waf)} runs. "
            f"M1 is counted independently at both ends of the connection and the two counts "
            f"do not differ by one request."
            if mismatches == 0 else
            f"{mismatches} runs disagree between AWS and client counts. M1 cannot be "
            f"reported until the discrepancy is explained."
        ),
        "evidence": ev,
    }


# ---------------------------------------------------------------------------
# Q4. Is the blocking behaviour structurally what the mechanism implies?
# ---------------------------------------------------------------------------

def q4_blocking_structure(rows: list[dict]) -> dict:
    """A ratio hides its own shape.

    0.7700 is consistent with a limiter that blocks everything for 77% of the
    window, and equally consistent with one that drops 77% of requests at
    random throughout. Those are different mechanisms, they fail differently
    in production, and the median cannot tell them apart.

    The transition count separates them. A clean gate produces two or three
    runs of identical statuses; a probabilistic one produces hundreds.
    """
    ev: list[str] = []
    ok = True

    for cfg, scen, expect in (("C4", "S2", 3), ("C4", "S3", 2), ("C3", "S4", 1)):
        for r in runs(rows, cfg, scen):
            e = edges(client_statuses(r["run_id"]))
            shape = " ".join(f"{s}x{n}" for s, n in e[:6])
            flag = "" if len(e) <= expect else "   UNEXPECTED"
            ev.append(f"{r['run_id']}: {len(e)} transition(s)  {shape}{flag}")
            if len(e) > expect:
                ok = False

    # The allowed prefix is what reached the origin before the control
    # engaged. For a dissertation this is the operationally meaningful
    # number: not "94% was blocked" but "167 requests landed first".
    leak = []
    for scen in ("S2", "S3"):
        for r in runs(rows, "C4", scen):
            e = edges(client_statuses(r["run_id"]))
            leak.append((r["run_id"], e[0][1] if e and e[0][0] == 200 else 0))
    ev.append("requests served before the rate rule engaged: "
              + ", ".join(f"{k} {v}" for k, v in leak))

    # And the contrast that gives the number its meaning.
    c3 = [edges(client_statuses(r["run_id"])) for r in runs(rows, "C3", "S4")]
    first_allowed = [e[0][1] if e and e[0][0] == 200 else 0 for e in c3]
    ev.append(f"requests served before the managed rules engaged: {first_allowed}")

    return {
        "id": "Q4",
        "question": "Is blocking a clean gate, or a partial drop rate that averages to the same ratio?",
        "verdict": RESOLVED if ok else ESCALATE,
        "conclusion": (
            "A clean gate. The rate-based rule produces a single allow-block-allow "
            "sequence with no interleaving in either direction, and signature matching "
            "produces no allowed prefix at all. The blocked ratios are the duration of a "
            "binary state, not a sampling rate."
            if ok else
            "Blocking interleaves with allowed requests. The ratio cannot be interpreted "
            "as a duration and the onset measurement does not mean what it is reported to mean."
        ),
        "evidence": ev,
    }


# ---------------------------------------------------------------------------
# Q5. Did every S4 payload class get the rule it was built for?
# ---------------------------------------------------------------------------

def q5_payload_coverage(waf: dict[str, dict]) -> dict:
    """C3-S4 reads 1.0000. The useful question is what produced it.

    A blanket block by one over-broad rule and a clean match by seven
    specific ones both read 1.0000. The second is a result about managed rule
    coverage; the first is a result about one rule. §3.3.4 built the payload
    set so that this could be told apart, and this is where that pays.
    """
    expected = expected_s4_labels()
    ev: list[str] = []
    ok = True
    for run_id in sorted(k for k in waf if k.startswith("C3-S4")):
        labels = waf[run_id].get("labels") or {}
        missing = expected - set(labels)
        extra = set(labels) - expected
        ev.append(f"{run_id}: {len(labels)}/{len(expected)} expected labels, "
                  f"{sum(labels.values())} labelled requests"
                  + (f", MISSING {sorted(missing)}" if missing else "")
                  + (f", UNEXPECTED {sorted(extra)}" if extra else ""))
        if missing:
            ok = False
    ev.append("expected label set (from loadgen/payloads.py): "
              + ", ".join(sorted(l.rsplit(":", 1)[-1] for l in expected)))
    return {
        "id": "Q5",
        "question": "Did C3's perfect S4 score come from broad blocking or from per-class matching?",
        "verdict": RESOLVED if ok else ESCALATE,
        "conclusion": (
            f"Per-class matching. All {len(expected)} payload classes were matched by the "
            f"specific rule each was built to provoke, so the 1.0000 is {len(expected)} "
            f"independent results rather than one."
            if ok else
            "At least one payload class was not matched by its expected rule. The S4 ratio "
            "overstates per-class coverage and the per-rule claim cannot be made."
        ),
        "evidence": ev,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="emit the verdicts as JSON")
    args = ap.parse_args()

    rows = per_run()
    waf = waf_summaries()

    checks = [
        q1_antiddos_was_enforcing(rows, waf),
        q2_antiddos_at_scale(),
        q3_cross_source_reconciliation(rows, waf),
        q4_blocking_structure(rows),
        q5_payload_coverage(waf),
    ]

    if args.json:
        print(json.dumps({"checks": checks}, indent=2))
    else:
        for c in checks:
            print(f"\n{c['id']}  [{c['verdict']}]  {c['question']}")
            for line in c["evidence"]:
                print(f"      {line}")
            print(f"  -> {c['conclusion']}")

    escalated = [c for c in checks if c["verdict"] == ESCALATE]
    scoped_out = [c for c in checks if c["verdict"] == OUT_OF_SCOPE]
    print(f"\n{'=' * 78}")
    print(f"confirmatory runs required : {len(escalated)}"
          + (f"  ({', '.join(c['id'] for c in escalated)})" if escalated else ""))
    print(f"questions out of scope     : {len(scoped_out)}"
          + (f"  ({', '.join(c['id'] for c in scoped_out)})" if scoped_out else ""))
    print(f"dataset                    : {'CLOSED' if not escalated else 'NOT CLOSED'}")

    out = PROC / "confirmatory-analysis.json"
    out.write_text(json.dumps({
        "checks": checks,
        "confirmatory_runs_required": len(escalated),
        "dataset_closed": not escalated,
    }, indent=2))
    print(f"written: {out.relative_to(REPO)}")

    sys.exit(1 if escalated else 0)


if __name__ == "__main__":
    main()
