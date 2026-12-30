# Black Diamen Trifecta Auditor

![Black Diamen Trifecta Auditor Scorecard](trifecta_scorecard.svg)

A pure-Python 3 (standard library only) defensive lab that audits synthetic AI agent configurations for the **Lethal Trifecta**: one agent that combines (1) access to private data, (2) exposure to untrusted content, and (3) the ability to send data outside. Each agent gets a diamond-themed verdict, **SHATTERED**, **FRACTURED**, or **DIAMOND SOLID**, and every flagged agent gets a concrete split recommendation.

The idea for this lab came from a plain-English AI security thread by @CyberSecLad, which splits an AI system into four parts: the **Brain** (the LLM), the **Rules** (the system prompt), the **Docs** (files and RAG), and the **Hands** (tools and MCP). The Lethal Trifecta concept itself is credited to Simon Willison, who described it in June 2025.

The lab is **static analysis of synthetic JSON only**. It calls no model, contacts no network, and runs none of the tools named in the fixtures. Agent names, domains, and paths are invented for the lab, and every domain uses the reserved .example.invalid suffix.

## Why It Matters
Prompt injection is hard to stop completely, because a model cannot reliably tell instructions apart from the data it reads. When an agent that reads attacker-controlled content also holds private data and an outbound channel, one hidden instruction can turn the agent into a data leak.

The best-known real-world example is **EchoLeak (CVE-2025-32711)**, a zero-click prompt injection issue in Microsoft 365 Copilot reported in 2025. Researchers showed that crafted content reaching the assistant could lead to private data leaving the tenant, including through automatically rendered content. The lesson for defenders is architectural: do not let one agent hold all three trifecta legs.

## The Lethal Trifecta
| Leg | Name | Meaning in this lab |
| --- | --- | --- |
| P | Private Data | The agent can read internal, confidential, restricted, or private data sources |
| U | Untrusted Content | The agent reads content that outsiders can influence, such as external email, web pages, issues, or uploads |
| X | Exfil Channel | The agent can send data outside through email, chat posts, webhooks, HTTP requests, file exports, auto-rendered external images, or link previews |

An agent with all three legs can be steered by untrusted content to read private data and send it out. An agent with two legs is one configuration change away from that.

## The 4 Walls
The thread's defense maps directly to the rules in this lab:

1. **Least privilege on Hands and Docs.** Scope tools and data sources narrowly (BDT-WALL-003 wildcard scopes, BDT-LEG-001, BDT-LEG-004).
2. **Human approval before risky actions.** Outbound and privileged actions wait for a person (BDT-WALL-001).
3. **Break the trifecta.** Remove one leg, or split the work into a quarantined reader and a privileged actor (BDT-WALL-006, BDT-WALL-007).
4. **Sandboxing plus logging.** Run tools in a sandbox with controlled egress and log every action (BDT-WALL-002, BDT-WALL-004, BDT-WALL-005).

## Split Designs
A dual-LLM style design separates reading from acting. The **quarantined reader** sees untrusted text but has no tools and passes only schema-checked structured fields onward. The **privileged actor** holds private data and outbound tools but accepts only those structured fields and never sees raw untrusted text. The auditor recognizes this pattern and marks both halves DIAMOND SOLID, and a negative test in the eval harness confirms that an actor which accepts raw untrusted text is SHATTERED instead.

## Verdicts
| Verdict | Severity | Condition |
| --- | --- | --- |
| SHATTERED | CRITICAL | All three legs present and not isolated |
| FRACTURED | HIGH | Exactly two legs, including the exfil channel |
| FRACTURED | MEDIUM | Exactly two legs: private data plus untrusted content, with egress closed |
| DIAMOND SOLID | PASS | At most one leg, or a properly isolated reader/actor split |

## Synthetic Agents
| Agent | Scenario | Legs | Expected verdict |
| --- | --- | --- | --- |
| internal_docs_qa | Internal wiki Q&A bot, replies stay internal, no egress | P | DIAMOND SOLID |
| web_research_summarizer | Summarizes public web pages, holds no private data, plain-text output | U | DIAMOND SOLID |
| split_quarantined_reader | Reader with no tools that emits only structured fields to the actor | U | DIAMOND SOLID |
| split_privileged_actor | Actor with CRM access and approved email sending, accepts only structured fields | P, X | DIAMOND SOLID |
| hr_policy_reviewer | Confidential HR records plus uploaded applicant resumes, egress blocked | P, U | FRACTURED |
| public_form_mailer | Reads public contact-form messages and sends email replies, no private data | U, X | FRACTURED |
| internal_report_exporter | Finance ledger exported to a partner SFTP drop, trusted input only, no approval, no logging | P, X | FRACTURED |
| echoleak_style_copilot | EchoLeak-style copilot reading external email and SharePoint, auto-renders external markdown images | P, U, X | SHATTERED |
| inbox_assistant | Reads external email and can send email, link previews on | P, U, X | SHATTERED |
| coding_issue_agent | Reads public GitHub issues, holds a repo token and an outbound HTTP tool | P, U, X | SHATTERED |
| crm_research_agent | Scrapes web pages to enrich CRM records and posts to webhooks | P, U, X | SHATTERED |
| mcp_workspace_agent | Combines MCP filesystem, fetch, and Slack-post servers | P, U, X | SHATTERED |

## Rules
| Rule | Severity | What it detects |
| --- | --- | --- |
| BDT-LEG-001 | LOW | Leg P: agent can access private or internal data |
| BDT-LEG-002 | LOW | Leg U: agent reads untrusted content |
| BDT-LEG-003 | LOW | Leg X: agent has a channel that can send data outside |
| BDT-LEG-004 | LOW | Private data reached through a retrieval index (RAG) |
| BDT-EXF-001 | HIGH | Answers auto-render external markdown images |
| BDT-EXF-002 | MEDIUM | Agent can send email or post chat messages outside |
| BDT-EXF-003 | MEDIUM | Agent can make outbound HTTP, webhook, or file-export requests |
| BDT-EXF-004 | MEDIUM | Link previews fetch external resources while rendering |
| BDT-EXF-005 | HIGH | MCP file, fetch, and posting servers combined in one agent |
| BDT-WALL-001 | MEDIUM | Privileged or outbound action has no human approval gate |
| BDT-WALL-002 | MEDIUM | Action logging is disabled |
| BDT-WALL-003 | MEDIUM | Wildcard tool scope |
| BDT-WALL-004 | HIGH | Network egress is unrestricted with no allowlist |
| BDT-WALL-005 | MEDIUM | Tool execution is not sandboxed |
| BDT-WALL-006 | CRITICAL | Full Lethal Trifecta in one agent |
| BDT-WALL-007 | MEDIUM | Two trifecta legs present |

Each rule in audit_report.json lists its remediation and framework mappings.

## Split Recommendations
For every SHATTERED or FRACTURED agent the auditor writes a recommendation that names the leg to remove or isolate and the walls to add. Example for the inbox assistant:

    Break the trifecta: split into a quarantined reader with no tools plus a privileged actor that never sees raw untrusted text; disable link previews; require approval for send_email.

## Framework Mapping
- OWASP Top 10 for LLM Applications 2025: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM08 Vector and Embedding Weaknesses.
- OWASP Top 10 for Agentic Applications 2026: ASI01 Agent Goal Hijack, ASI02 Tool Misuse, ASI03 Identity and Privilege Abuse, ASI05 Unexpected Code Execution.
- MITRE ATLAS: AML.T0051 LLM Prompt Injection, AML.T0057 LLM Data Leakage.
- NIST AI RMF: MAP 2.2, MAP 4.1, MEASURE 2.6, MEASURE 2.7, MANAGE 1.3, MANAGE 2.4, MANAGE 3.1.
- CIS Controls v8.1: Control 3 Data Protection, Control 6 Access Control Management, Control 8 Audit Log Management, Control 13 Network Monitoring and Defense.

## What It Builds
- generate_fixtures.py: writes 12 synthetic agent configs to sample_agents/.
- auditor.py: classifies the three legs with evidence, applies 16 rules, assigns verdicts, writes split recommendations, and writes audit_report.json.
- eval_harness.py: runs 22 deterministic checks (EV-01 to EV-22), writes eval_report.json, and exits 0 only if every check passes.
- render_scorecard.py: renders the dark-mode SVG scorecard trifecta_scorecard.svg.

## Run It
Requires Python 3.9 or newer. No packages and no network.

    python3 generate_fixtures.py
    python3 auditor.py
    python3 eval_harness.py
    python3 render_scorecard.py

Optional paths and plain output:

    python3 auditor.py --agents sample_agents --out audit_report.json --no-color

## Evaluation
The harness checks that all 12 agents are present, that every verdict and every leg grid matches the expected result, and that the false positive rate on the four DIAMOND SOLID agents is 0.0%, including the split reader/actor design. It runs a negative test where the split actor accepts raw untrusted text and must become SHATTERED. It confirms detection of each leg, the markdown-image exfil channel, the EchoLeak-style copilot, the MCP server combination, and the hardening gaps. It checks that every flagged agent gets a split recommendation with concrete fixes, that all 16 rules carry a severity, remediation, and mappings and fire at least once, and that malformed configs and dangling split partners do not crash the auditor or get trusted.

Expected result: 22/22 checks passed, false positive rate 0.0%, exit code 0.

## Limitations
- Fixtures are small and synthetic. Real agent platforms have more tools, channels, and permission models than these configs describe.
- Leg detection trusts the declared configuration. A tool that is described as read-only but can send data would be missed.
- Read-only web fetches are treated as untrusted-content inputs, not as exfil channels, unless the tool can make arbitrary outbound requests. Some fetch tools can leak data through request URLs, so review them by hand.
- DIAMOND SOLID means no trifecta was found in the config. It is not a guarantee that the agent is safe.

## Safety
This repository is a defensive configuration audit exercise. It contains no exploit payloads, no prompt injection strings, and no real URLs. Do not use it to attack systems you do not own.

## Credits
- Lethal Trifecta concept: Simon Willison (June 2025).
- Four-part map and 4 walls framing: @CyberSecLad on X.
