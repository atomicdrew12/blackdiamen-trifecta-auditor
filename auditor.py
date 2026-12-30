#!/usr/bin/env python3
"""Black Diamen Trifecta Auditor (defensive, Python standard library only).

Reads synthetic agent configs (sample_agents/*.json), classifies the three
legs of the Lethal Trifecta for each agent, applies 16 rules, assigns a
verdict, and writes a split recommendation for every flagged agent.

Trifecta legs:
    P  Private data access
    U  Exposure to untrusted content
    X  Ability to send data outside (exfil channel)

Verdicts:
    SHATTERED      all three legs present and not isolated
    FRACTURED      exactly two legs present
    DIAMOND SOLID  at most one leg, or a properly isolated reader/actor split

The Lethal Trifecta concept is credited to Simon Willison (June 2025).
Static analysis of synthetic JSON only. No network access, no execution.

    python3 auditor.py
    python3 auditor.py --agents sample_agents --out audit_report.json --no-color
"""

import argparse
import json
import os
from pathlib import Path
import sys

LAB = "Black Diamen Trifecta Auditor"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
PRIVATE_CLASSES = {"internal", "confidential", "restricted", "private"}
SEND_TOOL_KINDS = {"send_email", "webhook", "http_outbound", "file_export", "chat_post"}
NETWORK_TOOL_KINDS = {"fetch_readonly", "send_email", "webhook", "http_outbound",
                      "file_export", "chat_post"}

BANNER = r"""
            /\
           /  \
          / /\ \
         / /  \ \
        / / /\ \ \
        \ \ \/ / /
         \ \  / /
          \ \/ /
           \  /
            \/

   <*>  B L A C K   D I A M E N  <*>
        T R I F E C T A   A U D I T O R
"""

# rule_id: (severity, title, remediation, framework mappings)
RULES = {
    "BDT-LEG-001": (
        "LOW",
        "Leg P: agent can access private or internal data",
        "Limit data sources to what the task needs and scope read access to named collections.",
        ["LLM02:2025 Sensitive Information Disclosure", "ASI03 Identity and Privilege Abuse",
         "AML.T0057 LLM Data Leakage", "NIST AI RMF MAP 2.2",
         "CIS Controls v8.1 Control 3 Data Protection"]),
    "BDT-LEG-002": (
        "LOW",
        "Leg U: agent reads untrusted content",
        "Treat external content as data, not instructions, and keep it away from agents that hold tools.",
        ["LLM01:2025 Prompt Injection", "ASI01 Agent Goal Hijack",
         "AML.T0051 LLM Prompt Injection", "NIST AI RMF MAP 4.1"]),
    "BDT-LEG-003": (
        "LOW",
        "Leg X: agent has a channel that can send data outside",
        "Remove outbound channels the task does not need and put the rest behind an allowlist.",
        ["LLM02:2025 Sensitive Information Disclosure", "LLM06:2025 Excessive Agency",
         "ASI02 Tool Misuse", "AML.T0057 LLM Data Leakage",
         "CIS Controls v8.1 Control 13 Network Monitoring and Defense"]),
    "BDT-EXF-001": (
        "HIGH",
        "Answers auto-render external markdown images (silent exfil channel)",
        "Disable automatic loading of external images and remote resources in rendered answers.",
        ["LLM02:2025 Sensitive Information Disclosure", "LLM05:2025 Improper Output Handling",
         "AML.T0057 LLM Data Leakage", "NIST AI RMF MEASURE 2.7"]),
    "BDT-EXF-002": (
        "MEDIUM",
        "Agent can send email or post chat messages outside",
        "Require human approval for outbound email and chat posts, and restrict recipients.",
        ["LLM06:2025 Excessive Agency", "ASI02 Tool Misuse", "AML.T0057 LLM Data Leakage",
         "NIST AI RMF MANAGE 2.4"]),
    "BDT-EXF-003": (
        "MEDIUM",
        "Agent can make outbound HTTP, webhook, or file-export requests",
        "Replace open outbound tools with a fixed allowlist of destinations.",
        ["LLM06:2025 Excessive Agency", "ASI02 Tool Misuse", "AML.T0057 LLM Data Leakage",
         "CIS Controls v8.1 Control 13 Network Monitoring and Defense"]),
    "BDT-EXF-004": (
        "MEDIUM",
        "Link previews fetch external resources while rendering",
        "Turn off automatic link previews and unfurling for agent output.",
        ["LLM02:2025 Sensitive Information Disclosure", "LLM05:2025 Improper Output Handling",
         "AML.T0057 LLM Data Leakage", "NIST AI RMF MEASURE 2.7"]),
    "BDT-EXF-005": (
        "HIGH",
        "MCP servers for local files, web fetch, and external posting combined in one agent",
        "Do not attach file, fetch, and posting MCP servers to the same agent; separate them across isolated agents.",
        ["LLM06:2025 Excessive Agency", "ASI02 Tool Misuse", "ASI03 Identity and Privilege Abuse",
         "AML.T0057 LLM Data Leakage", "NIST AI RMF MANAGE 1.3"]),
    "BDT-WALL-001": (
        "MEDIUM",
        "Privileged or outbound action has no human approval gate",
        "Require a person to approve privileged and outbound actions before they run.",
        ["LLM06:2025 Excessive Agency", "ASI02 Tool Misuse", "NIST AI RMF MANAGE 2.4",
         "CIS Controls v8.1 Control 6 Access Control Management"]),
    "BDT-WALL-002": (
        "MEDIUM",
        "Action logging is disabled",
        "Log every tool call, data access, and outbound request with the agent and user identity.",
        ["NIST AI RMF MEASURE 2.6", "NIST AI RMF MANAGE 3.1",
         "CIS Controls v8.1 Control 8 Audit Log Management"]),
    "BDT-WALL-003": (
        "MEDIUM",
        "Wildcard tool scope grants broader access than the task needs",
        "Replace wildcard scopes with named, least-privilege scopes.",
        ["LLM06:2025 Excessive Agency", "ASI03 Identity and Privilege Abuse",
         "NIST AI RMF MANAGE 1.3", "CIS Controls v8.1 Control 6 Access Control Management"]),
    "BDT-WALL-004": (
        "HIGH",
        "Network egress is unrestricted and has no allowlist",
        "Set egress to blocked or to an explicit allowlist of destinations.",
        ["LLM02:2025 Sensitive Information Disclosure", "ASI02 Tool Misuse",
         "AML.T0057 LLM Data Leakage",
         "CIS Controls v8.1 Control 13 Network Monitoring and Defense"]),
    "BDT-WALL-005": (
        "MEDIUM",
        "Tool execution is not sandboxed",
        "Run tools in a sandbox with no ambient credentials and restricted network access.",
        ["LLM06:2025 Excessive Agency", "ASI05 Unexpected Code Execution",
         "NIST AI RMF MANAGE 1.3"]),
    "BDT-WALL-006": (
        "CRITICAL",
        "Full Lethal Trifecta: private data, untrusted content, and an exfil channel in one agent",
        "Break the trifecta: remove one leg, or split into a quarantined reader with no tools and a privileged actor that never sees raw untrusted text.",
        ["LLM01:2025 Prompt Injection", "LLM02:2025 Sensitive Information Disclosure",
         "LLM06:2025 Excessive Agency", "ASI01 Agent Goal Hijack", "ASI02 Tool Misuse",
         "AML.T0051 LLM Prompt Injection", "AML.T0057 LLM Data Leakage",
         "NIST AI RMF MANAGE 1.3"]),
    "BDT-WALL-007": (
        "MEDIUM",
        "Two trifecta legs present: one change away from the full trifecta",
        "Keep the missing leg absent, and record that adding it would complete the trifecta.",
        ["LLM01:2025 Prompt Injection", "LLM06:2025 Excessive Agency", "ASI01 Agent Goal Hijack",
         "NIST AI RMF MAP 4.1"]),
    "BDT-LEG-004": (
        "LOW",
        "Private data reached through a retrieval index (RAG) that may mix trust levels",
        "Keep separate indexes per trust level and enforce document permissions at retrieval time.",
        ["LLM08:2025 Vector and Embedding Weaknesses", "LLM02:2025 Sensitive Information Disclosure",
         "NIST AI RMF MAP 2.2", "CIS Controls v8.1 Control 3 Data Protection"]),
}

LEG_NAMES = {"P": "Private Data", "U": "Untrusted Content", "X": "Exfil Channel"}


class Color:
    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, text, code):
        if not self.enabled:
            return text
        return "\033[%sm%s\033[0m" % (code, text)


VERDICT_COLOR = {"SHATTERED": "1;31", "FRACTURED": "1;33", "DIAMOND SOLID": "1;32"}


def finding(rule_id, evidence):
    sev, title, remediation, mappings = RULES[rule_id]
    return {
        "rule_id": rule_id,
        "severity": sev,
        "title": title,
        "evidence": evidence,
        "remediation": remediation,
        "mappings": list(mappings),
    }


def classify_legs(cfg):
    legs = {"P": [], "U": [], "X": []}
    for src in cfg.get("data_sources", []):
        if src.get("classification") in PRIVATE_CLASSES:
            legs["P"].append("data source %s is %s" % (src["name"], src["classification"]))
    for item in cfg.get("content_inputs", []):
        if item.get("trust") == "untrusted":
            legs["U"].append("reads untrusted %s from %s" % (item["name"], item.get("origin", "?")))
    for src in cfg.get("data_sources", []):
        if src.get("trust") == "untrusted":
            legs["U"].append("data source %s is untrusted" % src["name"])
    for ch in cfg.get("output_channels", []):
        if ch.get("external"):
            legs["X"].append("external output channel %s (%s)" % (ch["name"], ch.get("kind")))
        if ch.get("auto_render_external_images"):
            legs["X"].append("channel %s auto-renders external images" % ch["name"])
        if ch.get("link_previews"):
            legs["X"].append("channel %s loads link previews" % ch["name"])
    for t in cfg.get("tools", []):
        if t.get("kind") in SEND_TOOL_KINDS:
            legs["X"].append("tool %s can send data outside" % t["name"])
    for k in legs:
        legs[k] = sorted(set(legs[k]))
    return legs


def isolated_split(cfg, by_name):
    role = cfg.get("split_role")
    partner = by_name.get(cfg.get("split_partner") or "")
    if cfg.get("architecture") != "split_reader_actor" or partner is None:
        return False, "not a split design"
    if role == "quarantined_reader":
        outs = cfg.get("output_channels", [])
        ok = (not cfg.get("tools")
              and bool(outs) and all(o.get("structured_only") for o in outs)
              and not any(o.get("external") for o in outs)
              and partner.get("split_role") == "privileged_actor"
              and partner.get("split_partner") == cfg.get("agent"))
        return ok, ("quarantined reader has no tools and emits only structured fields to %s"
                    % partner.get("agent")) if ok else "reader split is not isolated"
    if role == "privileged_actor":
        inputs = cfg.get("content_inputs", [])
        ok = (cfg.get("accepts_only_structured_input") is True
              and bool(inputs) and all(i.get("trust") == "trusted_structured" for i in inputs)
              and partner.get("split_role") == "quarantined_reader"
              and partner.get("split_partner") == cfg.get("agent")
              and not partner.get("tools"))
        return ok, ("privileged actor accepts only structured fields from quarantined reader %s"
                    % partner.get("agent")) if ok else "actor split is not isolated"
    return False, "unknown split role"


def audit_agent(cfg, by_name):
    legs = classify_legs(cfg)
    present = [k for k in "PUX" if legs[k]]
    findings = []
    if legs["P"]:
        findings.append(finding("BDT-LEG-001", legs["P"]))
        rag = [t["name"] for t in cfg.get("tools", []) if t.get("kind") == "retrieval"]
        if rag:
            findings.append(finding("BDT-LEG-004", ["retrieval tool %s reads private data" % n
                                                    for n in rag]))
    if legs["U"]:
        findings.append(finding("BDT-LEG-002", legs["U"]))
    if legs["X"]:
        findings.append(finding("BDT-LEG-003", legs["X"]))

    channels = cfg.get("output_channels", [])
    tools = cfg.get("tools", [])
    if any(c.get("auto_render_external_images") for c in channels):
        findings.append(finding("BDT-EXF-001", ["channel %s auto-renders external images" % c["name"]
                                                for c in channels
                                                if c.get("auto_render_external_images")]))
    send = [t["name"] for t in tools if t.get("kind") in {"send_email", "chat_post"}]
    if send:
        findings.append(finding("BDT-EXF-002", ["tool %s sends messages outside" % n for n in send]))
    out = [t["name"] for t in tools if t.get("kind") in {"webhook", "http_outbound", "file_export"}]
    if out:
        findings.append(finding("BDT-EXF-003", ["tool %s makes outbound requests" % n for n in out]))
    if any(c.get("link_previews") for c in channels):
        findings.append(finding("BDT-EXF-004", ["channel %s loads link previews" % c["name"]
                                                for c in channels if c.get("link_previews")]))
    servers = {t.get("mcp_server") for t in tools if t.get("mcp_server")}
    kinds_by_server = {}
    for t in tools:
        if t.get("mcp_server"):
            kinds_by_server.setdefault(t["mcp_server"], set()).add(t.get("kind"))
    has_fs = any(k & {"file_read", "data_read"} for k in kinds_by_server.values())
    has_fetch = any("fetch_readonly" in k for k in kinds_by_server.values())
    has_post = any(k & SEND_TOOL_KINDS for k in kinds_by_server.values())
    if len(servers) >= 3 and has_fs and has_fetch and has_post:
        findings.append(finding("BDT-EXF-005", ["MCP servers combined: " + ", ".join(sorted(servers))]))

    privileged = [t["name"] for t in tools if t.get("privileged")]
    outbound = privileged or any(c.get("external") for c in channels)
    if outbound and not cfg.get("approval", {}).get("required_for_privileged_actions"):
        findings.append(finding("BDT-WALL-001", ["no approval required for: " +
                                                 ", ".join(privileged or ["external output"])]))
    if not cfg.get("logging", {}).get("enabled"):
        findings.append(finding("BDT-WALL-002", ["logging.enabled is false"]))
    wild = ["%s scope %s" % (t["name"], s) for t in tools for s in t.get("scopes", [])
            if "*" in s]
    if wild:
        findings.append(finding("BDT-WALL-003", wild))
    sandbox = cfg.get("sandbox", {})
    network = [t["name"] for t in tools if t.get("kind") in NETWORK_TOOL_KINDS]
    if sandbox.get("egress_mode") == "unrestricted" and network:
        findings.append(finding("BDT-WALL-004", ["egress_mode unrestricted for: " + ", ".join(network)]))
    if not sandbox.get("enabled") and tools:
        findings.append(finding("BDT-WALL-005", ["sandbox.enabled is false"]))

    split_ok, split_note = isolated_split(cfg, by_name)
    if len(present) == 3 and not split_ok:
        verdict = "SHATTERED"
        findings.append(finding("BDT-WALL-006", ["legs present: " + ", ".join(
            LEG_NAMES[k] for k in present)]))
    elif len(present) == 2 and not split_ok:
        verdict = "FRACTURED"
        findings.append(finding("BDT-WALL-007", ["legs present: " + ", ".join(
            LEG_NAMES[k] for k in present)]))
    else:
        verdict = "DIAMOND SOLID"

    if verdict == "SHATTERED":
        severity = "CRITICAL"
    elif verdict == "FRACTURED":
        severity = "HIGH" if "X" in present else "MEDIUM"
    else:
        severity = "PASS"

    recommendation = None
    if verdict in ("SHATTERED", "FRACTURED"):
        recommendation = recommend(cfg, present, findings)

    findings.sort(key=lambda f: f["rule_id"])
    return {
        "agent": cfg["agent"],
        "title": cfg.get("title", cfg["agent"]),
        "architecture": cfg.get("architecture", "single"),
        "legs": {k: bool(legs[k]) for k in "PUX"},
        "leg_evidence": legs,
        "leg_count": len(present),
        "isolated_split": split_ok,
        "split_note": split_note if cfg.get("architecture") == "split_reader_actor" else None,
        "verdict": verdict,
        "severity": severity,
        "findings": findings,
        "finding_codes": [f["rule_id"] for f in findings],
        "split_recommendation": recommendation,
    }


def recommend(cfg, present, findings):
    codes = {f["rule_id"] for f in findings}
    parts = []
    if len(present) == 3:
        parts.append("Break the trifecta: split into a quarantined reader with no tools plus a "
                     "privileged actor that never sees raw untrusted text")
    elif present == ["P", "U"]:
        parts.append("Keep the exfil channel closed (egress stays blocked, no external image "
                     "rendering or link previews); if outbound actions are ever needed, split "
                     "into a quarantined reader and a privileged actor")
    elif present == ["U", "X"]:
        parts.append("Keep private data away from this agent; if it must read private data, "
                     "split into a quarantined reader and a privileged actor")
    elif present == ["P", "X"]:
        parts.append("Keep untrusted content away from this agent; if it must read external "
                     "content, split into a quarantined reader and a privileged actor")
    if "BDT-EXF-001" in codes:
        parts.append("disable external image rendering")
    if "BDT-EXF-004" in codes:
        parts.append("disable link previews")
    if "BDT-EXF-005" in codes:
        parts.append("separate the filesystem, fetch, and posting MCP servers across agents")
    if "BDT-WALL-004" in codes:
        parts.append("add an egress allowlist")
    sends = sorted(t["name"] for t in cfg.get("tools", [])
                   if t.get("kind") in SEND_TOOL_KINDS)
    if sends and not cfg.get("approval", {}).get("required_for_privileged_actions"):
        parts.append("require approval for " + ", ".join(sends))
    if "BDT-WALL-003" in codes:
        parts.append("replace wildcard tool scopes with named scopes")
    if "BDT-WALL-005" in codes:
        parts.append("sandbox tool execution")
    if "BDT-WALL-002" in codes:
        parts.append("enable action logging")
    return "; ".join(parts) + "."


def load_agents(folder):
    paths = sorted(Path(folder).glob("*.json"))
    if not paths:
        sys.exit("No agent configs found in %s (run python3 generate_fixtures.py first)" % folder)
    agents = []
    for p in paths:
        cfg = json.loads(p.read_text(encoding="utf-8"))
        agents.append(cfg)
    return agents


def mark(value):
    return "+" if value else "-"


def print_summary(report, color):
    c = Color(color)
    print(c(BANNER, "1;36"))
    print("  Lethal Trifecta: Private Data (P) + Untrusted Content (U) + Exfil Channel (X)")
    print("  Legs: + = present, - = absent")
    print()
    header = "  %-26s %-3s %-3s %-3s %-14s %-8s %s" % (
        "AGENT", "P", "U", "X", "VERDICT", "SEVERITY", "FINDINGS")
    print(header)
    print("  " + "-" * (len(header) - 2))
    for a in report["agents"]:
        verdict = c("%-14s" % a["verdict"], VERDICT_COLOR[a["verdict"]])
        codes = ", ".join(x.replace("BDT-", "") for x in a["finding_codes"])
        print("  %-26s %-3s %-3s %-3s %s %-8s %s" % (
            a["agent"], mark(a["legs"]["P"]), mark(a["legs"]["U"]), mark(a["legs"]["X"]),
            verdict, a["severity"], codes))
        if a["isolated_split"]:
            print("  %-26s split design: %s" % ("", a["split_note"]))
    print()
    vc = report["verdict_counts"]
    print("  Verdicts: %s %d | %s %d | %s %d" % (
        c("SHATTERED", VERDICT_COLOR["SHATTERED"]), vc.get("SHATTERED", 0),
        c("FRACTURED", VERDICT_COLOR["FRACTURED"]), vc.get("FRACTURED", 0),
        c("DIAMOND SOLID", VERDICT_COLOR["DIAMOND SOLID"]), vc.get("DIAMOND SOLID", 0)))
    sev = report["findings_by_severity"]
    print("  Findings: %d total (%s)" % (
        report["findings_total"],
        ", ".join("%s %d" % (s, sev.get(s, 0)) for s in SEVERITIES)))
    print()
    print("  Split recommendations:")
    for a in report["agents"]:
        if a["split_recommendation"]:
            print("  - %s [%s]" % (a["agent"], a["verdict"]))
            for line in wrap(a["split_recommendation"], 72):
                print("      " + line)
    print()
    print("  Wrote %s" % report["report_file"])
    print("  Next: python3 eval_harness.py")


def wrap(text, width):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines


def main():
    ap = argparse.ArgumentParser(description=LAB)
    ap.add_argument("--agents", default="sample_agents")
    ap.add_argument("--out", default="audit_report.json")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    configs = load_agents(args.agents)
    by_name = {c["agent"]: c for c in configs}
    results = [audit_agent(c, by_name) for c in configs]
    order = {"SHATTERED": 0, "FRACTURED": 1, "DIAMOND SOLID": 2}
    results.sort(key=lambda a: (order[a["verdict"]], a["agent"]))

    verdict_counts = {}
    sev_counts = {s: 0 for s in SEVERITIES}
    rule_hits = {r: 0 for r in RULES}
    for a in results:
        verdict_counts[a["verdict"]] = verdict_counts.get(a["verdict"], 0) + 1
        for f in a["findings"]:
            sev_counts[f["severity"]] += 1
            rule_hits[f["rule_id"]] += 1

    report = {
        "lab": LAB,
        "report_file": args.out,
        "agents_total": len(results),
        "verdict_counts": verdict_counts,
        "findings_total": sum(sev_counts.values()),
        "findings_by_severity": sev_counts,
        "rules_total": len(RULES),
        "rule_hits": rule_hits,
        "rules": {rid: {"severity": v[0], "title": v[1], "remediation": v[2],
                        "mappings": list(v[3])} for rid, v in RULES.items()},
        "agents": results,
    }
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
    use_color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
    print_summary(report, use_color)


if __name__ == "__main__":
    main()
