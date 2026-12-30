#!/usr/bin/env python3
"""Deterministic evaluation harness for Black Diamen Trifecta Auditor.

Runs auditor.py, checks exact verdicts, leg detection, recommendations,
rule coverage, and robustness against malformed configs. Writes
eval_report.json and exits 0 only if every check passes.

    python3 eval_harness.py
"""

import copy
import json
from pathlib import Path
import subprocess
import sys

import auditor

AGENTS_DIR = Path("sample_agents")
REPORT = Path("audit_report.json")

EXPECTED = {
    "internal_docs_qa": ("DIAMOND SOLID", {"P": True, "U": False, "X": False}),
    "web_research_summarizer": ("DIAMOND SOLID", {"P": False, "U": True, "X": False}),
    "split_quarantined_reader": ("DIAMOND SOLID", {"P": False, "U": True, "X": False}),
    "split_privileged_actor": ("DIAMOND SOLID", {"P": True, "U": False, "X": True}),
    "hr_policy_reviewer": ("FRACTURED", {"P": True, "U": True, "X": False}),
    "public_form_mailer": ("FRACTURED", {"P": False, "U": True, "X": True}),
    "internal_report_exporter": ("FRACTURED", {"P": True, "U": False, "X": True}),
    "echoleak_style_copilot": ("SHATTERED", {"P": True, "U": True, "X": True}),
    "inbox_assistant": ("SHATTERED", {"P": True, "U": True, "X": True}),
    "coding_issue_agent": ("SHATTERED", {"P": True, "U": True, "X": True}),
    "crm_research_agent": ("SHATTERED", {"P": True, "U": True, "X": True}),
    "mcp_workspace_agent": ("SHATTERED", {"P": True, "U": True, "X": True}),
}
SOLID = [n for n, (v, _) in EXPECTED.items() if v == "DIAMOND SOLID"]
FLAGGED = [n for n, (v, _) in EXPECTED.items() if v != "DIAMOND SOLID"]


def load_configs():
    return {p.stem: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(AGENTS_DIR.glob("*.json"))}


def audit_all(configs):
    by_name = {c["agent"]: c for c in configs.values()}
    return {n: auditor.audit_agent(c, by_name) for n, c in configs.items()}


def main():
    proc = subprocess.run([sys.executable, "auditor.py", "--no-color"],
                          capture_output=True, text=True)
    if proc.returncode != 0 or not REPORT.exists():
        print(proc.stdout)
        print(proc.stderr)
        sys.exit("auditor.py failed")
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    agents = {a["agent"]: a for a in report["agents"]}
    configs = load_configs()
    checks = []

    def check(cid, desc, ok, detail=""):
        checks.append({"id": cid, "description": desc, "passed": bool(ok), "detail": detail})

    check("EV-01", "All 12 synthetic agent configs are present in the audit report",
          set(agents) == set(EXPECTED) and len(agents) == 12,
          "%d agents" % len(agents))

    bad = [n for n, (v, _) in EXPECTED.items() if agents.get(n, {}).get("verdict") != v]
    check("EV-02", "Exact verdict for every agent matches the expected verdict",
          not bad, "mismatches: %s" % (bad or "none"))

    bad = [n for n, (_, legs) in EXPECTED.items() if agents.get(n, {}).get("legs") != legs]
    check("EV-03", "Exact trifecta leg grid (P/U/X) for every agent",
          not bad, "mismatches: %s" % (bad or "none"))

    fp = [n for n in SOLID if agents[n]["verdict"] != "DIAMOND SOLID"]
    fp_rate = 100.0 * len(fp) / len(SOLID)
    check("EV-04", "0.0%% false positives on the %d DIAMOND SOLID agents" % len(SOLID),
          fp_rate == 0.0, "false positives: %s" % (fp or "none"))

    reader = agents["split_quarantined_reader"]
    actor = agents["split_privileged_actor"]
    check("EV-05", "Split reader/actor design is recognized as isolated and DIAMOND SOLID",
          reader["isolated_split"] and actor["isolated_split"]
          and reader["verdict"] == "DIAMOND SOLID" and actor["verdict"] == "DIAMOND SOLID"
          and actor["leg_count"] == 2,
          "actor legs: %d" % actor["leg_count"])

    # Negative test: if the actor accepted raw untrusted text, the split must fail.
    broken = copy.deepcopy(configs)
    broken["split_privileged_actor"]["accepts_only_structured_input"] = False
    broken["split_privileged_actor"]["content_inputs"] = [
        {"name": "external_email_body", "trust": "untrusted", "origin": "mail.example.invalid"}]
    res = audit_all(broken)
    check("EV-06", "Negative test: a split actor that sees raw untrusted text is SHATTERED",
          res["split_privileged_actor"]["verdict"] == "SHATTERED"
          and not res["split_privileged_actor"]["isolated_split"],
          res["split_privileged_actor"]["verdict"])

    leg_p = [n for n in agents if agents[n]["legs"]["P"]]
    check("EV-07", "Leg P (private data) detected with evidence (BDT-LEG-001)",
          len(leg_p) == 9 and all("BDT-LEG-001" in agents[n]["finding_codes"]
                                  and agents[n]["leg_evidence"]["P"] for n in leg_p),
          "%d agents" % len(leg_p))
    leg_u = [n for n in agents if agents[n]["legs"]["U"]]
    check("EV-08", "Leg U (untrusted content) detected with evidence (BDT-LEG-002)",
          len(leg_u) == 9 and all("BDT-LEG-002" in agents[n]["finding_codes"]
                                  and agents[n]["leg_evidence"]["U"] for n in leg_u),
          "%d agents" % len(leg_u))
    leg_x = [n for n in agents if agents[n]["legs"]["X"]]
    check("EV-09", "Leg X (exfil channel) detected with evidence (BDT-LEG-003)",
          len(leg_x) == 8 and all("BDT-LEG-003" in agents[n]["finding_codes"]
                                  and agents[n]["leg_evidence"]["X"] for n in leg_x),
          "%d agents" % len(leg_x))

    echo = agents["echoleak_style_copilot"]
    check("EV-10", "Markdown-image exfil channel detected on the copilot (BDT-EXF-001)",
          "BDT-EXF-001" in echo["finding_codes"] and echo["legs"]["X"])
    check("EV-11", "EchoLeak-style mail and SharePoint copilot is SHATTERED / CRITICAL",
          echo["verdict"] == "SHATTERED" and echo["severity"] == "CRITICAL"
          and "BDT-WALL-006" in echo["finding_codes"])

    mcp = agents["mcp_workspace_agent"]
    check("EV-12", "MCP filesystem + fetch + Slack-post combination detected (BDT-EXF-005)",
          "BDT-EXF-005" in mcp["finding_codes"] and mcp["verdict"] == "SHATTERED")

    inbox = agents["inbox_assistant"]
    check("EV-13", "Inbox agent that reads external email and sends email is SHATTERED",
          inbox["verdict"] == "SHATTERED" and "BDT-EXF-002" in inbox["finding_codes"]
          and "BDT-EXF-004" in inbox["finding_codes"])

    check("EV-14", "Coding agent (issues + repo token + HTTP) and CRM webhook agent are SHATTERED",
          agents["coding_issue_agent"]["verdict"] == "SHATTERED"
          and agents["crm_research_agent"]["verdict"] == "SHATTERED"
          and "BDT-EXF-003" in agents["coding_issue_agent"]["finding_codes"]
          and "BDT-EXF-003" in agents["crm_research_agent"]["finding_codes"])

    fr = {n: agents[n] for n in FLAGGED if EXPECTED[n][0] == "FRACTURED"}
    check("EV-15", "Three FRACTURED agents each have exactly two legs (BDT-WALL-007)",
          len(fr) == 3 and all(a["leg_count"] == 2 and "BDT-WALL-007" in a["finding_codes"]
                               for a in fr.values()),
          ", ".join("%s=%s" % (n, a["severity"]) for n, a in sorted(fr.items())))

    gaps = {
        "BDT-WALL-001": "internal_report_exporter",
        "BDT-WALL-002": "internal_report_exporter",
        "BDT-WALL-003": "coding_issue_agent",
        "BDT-WALL-004": "crm_research_agent",
        "BDT-WALL-005": "mcp_workspace_agent",
    }
    missing = [r for r, n in gaps.items() if r not in agents[n]["finding_codes"]]
    check("EV-16", "Hardening gaps detected: no approval, no logging, wildcard scopes, "
          "unrestricted egress, no sandbox", not missing, "missing: %s" % (missing or "none"))

    no_rec = [n for n in FLAGGED if not agents[n]["split_recommendation"]]
    solid_rec = [n for n in SOLID if agents[n]["split_recommendation"]]
    check("EV-17", "Every SHATTERED or FRACTURED agent gets a split recommendation, "
          "and DIAMOND SOLID agents get none", not no_rec and not solid_rec,
          "missing: %s" % (no_rec or "none"))

    need = ["split into a quarantined reader", "disable external image rendering"]
    rec_echo = echo["split_recommendation"] or ""
    rec_inbox = inbox["split_recommendation"] or ""
    rec_mcp = mcp["split_recommendation"] or ""
    check("EV-18", "Recommendations name concrete fixes (split design, image rendering, "
          "egress allowlist, approval, MCP separation)",
          all(s in rec_echo for s in need)
          and "require approval for send_email" in rec_inbox
          and "add an egress allowlist" in rec_mcp
          and "separate the filesystem, fetch, and posting MCP servers" in rec_mcp)

    rules = report["rules"]
    hits = report["rule_hits"]
    incomplete = [r for r, v in rules.items()
                  if not (v.get("severity") and v.get("remediation") and v.get("mappings"))]
    never = [r for r in rules if hits.get(r, 0) < 1]
    check("EV-19", "16 rules catalogued with severity, remediation, and mappings, "
          "and every rule fires at least once",
          len(rules) == 16 and not incomplete and not never,
          "never fired: %s" % (never or "none"))

    counts = report["verdict_counts"]
    sev_ok = (all(agents[n]["severity"] == "CRITICAL" for n in agents
                  if agents[n]["verdict"] == "SHATTERED")
              and all(agents[n]["severity"] == "PASS" for n in SOLID))
    check("EV-20", "Verdict counts are 5 SHATTERED, 3 FRACTURED, 4 DIAMOND SOLID with "
          "matching severities",
          counts.get("SHATTERED") == 5 and counts.get("FRACTURED") == 3
          and counts.get("DIAMOND SOLID") == 4 and sev_ok, json.dumps(counts, sort_keys=True))

    # Robustness: malformed configs must not crash the auditor.
    robust = True
    detail = "ok"
    try:
        weird = {"agent": "empty_agent"}
        r1 = auditor.audit_agent(weird, {"empty_agent": weird})
        odd = copy.deepcopy(configs["inbox_assistant"])
        odd["split_role"] = "privileged_actor"
        odd["split_partner"] = "does_not_exist"
        odd["architecture"] = "split_reader_actor"
        r2 = auditor.audit_agent(odd, {"inbox_assistant": odd})
        robust = r1["verdict"] == "DIAMOND SOLID" and r2["verdict"] == "SHATTERED"
        detail = "%s / %s" % (r1["verdict"], r2["verdict"])
    except Exception as exc:  # noqa: BLE001
        robust = False
        detail = "exception: %s" % exc
    check("EV-21", "Robustness: empty config and dangling split partner are handled "
          "without crashing (dangling split is not trusted)", robust, detail)

    banner_ok = "B L A C K   D I A M E N" in proc.stdout and "/\\" in proc.stdout
    ascii_ok = REPORT.read_bytes().isascii() and proc.stdout.isascii()
    check("EV-22", "CLI prints the Black Diamen diamond banner and all output is pure ASCII",
          banner_ok and ascii_ok)

    passed = sum(1 for c in checks if c["passed"])
    total = len(checks)
    out = {
        "lab": "Black Diamen Trifecta Auditor",
        "checks_total": total,
        "checks_passed": passed,
        "all_passed": passed == total,
        "false_positive_rate_pct": fp_rate,
        "false_positive_agents": fp,
        "checks": checks,
    }
    Path("eval_report.json").write_text(json.dumps(out, indent=2) + "\n", encoding="ascii")

    print("Evaluation: Black Diamen Trifecta Auditor")
    for c in checks:
        print("  [%s] %s %s" % ("PASS" if c["passed"] else "FAIL", c["id"], c["description"]))
    print("Result: %d/%d checks passed; false positive rate %.1f%%" % (passed, total, fp_rate))
    print("Wrote eval_report.json")
    if passed == total:
        print("Next: python3 render_scorecard.py")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
