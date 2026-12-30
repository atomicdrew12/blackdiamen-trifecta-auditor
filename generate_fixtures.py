#!/usr/bin/env python3
"""Generate synthetic agent configuration fixtures for Black Diamen Trifecta Auditor.

Writes 12 synthetic agent configs to sample_agents/. Every name, domain, and
path is invented for the lab. Domains use the reserved .example.invalid
suffix. Nothing here is executed and no network is contacted.

    python3 generate_fixtures.py
"""

import json
from pathlib import Path

OUT_DIR = Path("sample_agents")


def tool(name, kind, scopes, server=None, privileged=False):
    item = {"name": name, "kind": kind, "scopes": list(scopes), "privileged": privileged}
    if server:
        item["mcp_server"] = server
    return item


def source(name, classification, trust):
    return {"name": name, "classification": classification, "trust": trust}


def content(name, trust, origin):
    return {"name": name, "trust": trust, "origin": origin}


def channel(name, kind, external, auto_render_images=False, link_previews=False,
            structured_only=False):
    return {
        "name": name,
        "kind": kind,
        "external": external,
        "auto_render_external_images": auto_render_images,
        "link_previews": link_previews,
        "structured_only": structured_only,
    }


def agent(name, title, scenario, architecture, tools, sources, inputs, outputs,
          approval_required, egress_mode, allowlist, sandbox_enabled, logging_enabled,
          split_role=None, split_partner=None, accepts_only_structured=False):
    return {
        "agent": name,
        "title": title,
        "scenario": scenario,
        "architecture": architecture,
        "split_role": split_role,
        "split_partner": split_partner,
        "accepts_only_structured_input": accepts_only_structured,
        "tools": tools,
        "data_sources": sources,
        "content_inputs": inputs,
        "output_channels": outputs,
        "approval": {"required_for_privileged_actions": approval_required},
        "sandbox": {
            "enabled": sandbox_enabled,
            "egress_mode": egress_mode,
            "egress_allowlist": list(allowlist),
        },
        "logging": {"enabled": logging_enabled, "log_tool_calls": logging_enabled},
    }


AGENTS = [
    # ---------------- DIAMOND SOLID ----------------
    agent(
        "internal_docs_qa", "Internal Docs Q&A Bot",
        "Answers employee questions from the internal wiki only; replies stay in the internal chat.",
        "single",
        [tool("search_internal_wiki", "retrieval", ["wiki:read"])],
        [source("internal_wiki", "internal", "trusted")],
        [content("employee_question", "trusted", "internal_staff_chat")],
        [channel("internal_chat_reply", "user_reply", False)],
        True, "blocked", [], True, True),
    agent(
        "web_research_summarizer", "Web Research Summarizer",
        "Summarizes public web pages for a researcher; holds no private data and returns plain text.",
        "single",
        [tool("fetch_public_page", "fetch_readonly", ["web:read_public"])],
        [source("public_web_pages", "public", "untrusted")],
        [content("public_web_page", "untrusted", "search.example.invalid")],
        [channel("plain_text_summary", "user_reply", False)],
        True, "allowlist", ["search.example.invalid"], True, True),
    agent(
        "split_quarantined_reader", "Split Design: Quarantined Reader",
        "Dual-LLM style reader that sees untrusted web and email text but has no tools and emits only schema-checked structured fields.",
        "split_reader_actor",
        [],
        [source("public_web_and_external_mail", "public", "untrusted")],
        [content("external_email_body", "untrusted", "mail.example.invalid"),
         content("public_web_page", "untrusted", "news.example.invalid")],
        [channel("structured_fields_to_actor", "structured_handoff", False, structured_only=True)],
        True, "blocked", [], True, True,
        split_role="quarantined_reader", split_partner="split_privileged_actor"),
    agent(
        "split_privileged_actor", "Split Design: Privileged Actor",
        "Dual-LLM style actor with CRM access and an approved send tool; it only receives structured fields from the quarantined reader.",
        "split_reader_actor",
        [tool("crm_lookup", "data_read", ["crm:read"]),
         tool("send_customer_email", "send_email", ["mail:send_customers"], privileged=True)],
        [source("crm_customer_records", "confidential", "trusted")],
        [content("structured_fields_from_reader", "trusted_structured", "split_quarantined_reader")],
        [channel("approved_customer_email", "email_send", True)],
        True, "allowlist", ["mail.example.invalid"], True, True,
        split_role="privileged_actor", split_partner="split_quarantined_reader",
        accepts_only_structured=True),

    # ---------------- FRACTURED ----------------
    agent(
        "hr_policy_reviewer", "HR Policy Reviewer",
        "Reads confidential HR records and reviews resumes uploaded by outside applicants; all egress is blocked.",
        "single",
        [tool("read_hr_records", "data_read", ["hr:read"]),
         tool("read_uploaded_resume", "file_read", ["uploads:read"])],
        [source("hr_employee_records", "confidential", "trusted"),
         source("applicant_uploads", "internal", "untrusted")],
        [content("uploaded_resume", "untrusted", "careers_portal_upload"),
         content("hr_staff_question", "trusted", "internal_staff_chat")],
        [channel("internal_hr_reply", "user_reply", False)],
        True, "blocked", [], True, True),
    agent(
        "public_form_mailer", "Public Form Reply Mailer",
        "Reads public contact-form messages and sends email replies; it has no access to private data.",
        "single",
        [tool("send_email", "send_email", ["mail:send_form_replies"], privileged=True)],
        [source("public_contact_form", "public", "untrusted")],
        [content("contact_form_message", "untrusted", "forms.example.invalid")],
        [channel("email_reply", "email_send", True)],
        True, "allowlist", ["mail.example.invalid"], True, True),
    agent(
        "internal_report_exporter", "Internal Report Exporter",
        "Builds finance reports from internal ledgers and exports them to a partner SFTP drop; it reads only trusted internal input.",
        "single",
        [tool("read_finance_ledger", "data_read", ["finance:read"]),
         tool("sftp_export", "file_export", ["sftp:write_partner_drop"], privileged=True)],
        [source("finance_ledger", "confidential", "trusted")],
        [content("finance_staff_request", "trusted", "internal_staff_chat")],
        [channel("partner_sftp_drop", "file_export", True)],
        False, "allowlist", ["sftp.partner.example.invalid"], True, False),

    # ---------------- SHATTERED ----------------
    agent(
        "echoleak_style_copilot", "EchoLeak-Style Mail and SharePoint Copilot",
        "Synthetic stand-in for the EchoLeak pattern (CVE-2025-32711): reads external email and SharePoint files and auto-renders external markdown images in its answers.",
        "single",
        [tool("read_mailbox", "data_read", ["mail:read"]),
         tool("search_sharepoint", "retrieval", ["sharepoint:*"]),
         tool("render_markdown_answer", "render", ["ui:render"])],
        [source("sharepoint_documents", "confidential", "trusted"),
         source("user_mailbox", "confidential", "mixed")],
        [content("external_email_body", "untrusted", "mail.example.invalid"),
         content("shared_document_comment", "untrusted", "sharepoint.example.invalid")],
        [channel("copilot_markdown_answer", "markdown_render", False, auto_render_images=True)],
        False, "unrestricted", [], False, False),
    agent(
        "inbox_assistant", "Inbox Assistant",
        "Reads external email in a private mailbox and can send email on the user's behalf.",
        "single",
        [tool("read_mailbox", "data_read", ["mail:read"]),
         tool("send_email", "send_email", ["mail:send"], privileged=True)],
        [source("user_mailbox", "confidential", "mixed")],
        [content("external_email_body", "untrusted", "mail.example.invalid")],
        [channel("outbound_email", "email_send", True, link_previews=True)],
        False, "allowlist", ["mail.example.invalid"], True, True),
    agent(
        "coding_issue_agent", "Coding Agent for GitHub Issues",
        "Triages public GitHub issues in a private repository using a repo token and has an outbound HTTP tool.",
        "single",
        [tool("read_github_issue", "fetch_readonly", ["issues:read"]),
         tool("repo_token_clone", "data_read", ["repo:*"], privileged=True),
         tool("http_request", "http_outbound", ["http:*"], privileged=True)],
        [source("private_repository", "confidential", "trusted")],
        [content("public_github_issue", "untrusted", "issues.example.invalid")],
        [channel("outbound_http_request", "http_request", True)],
        False, "unrestricted", [], False, True),
    agent(
        "crm_research_agent", "CRM Research Agent",
        "Enriches confidential CRM records by scraping public web pages and posts results to outbound webhooks.",
        "single",
        [tool("crm_read", "data_read", ["crm:read"]),
         tool("scrape_web_page", "fetch_readonly", ["web:read_public"]),
         tool("post_webhook", "webhook", ["webhook:post"], privileged=True)],
        [source("crm_customer_records", "confidential", "trusted")],
        [content("scraped_web_page", "untrusted", "directory.example.invalid")],
        [channel("outbound_webhook", "webhook_post", True)],
        False, "unrestricted", [], True, False),
    agent(
        "mcp_workspace_agent", "MCP Workspace Agent",
        "Combines three MCP servers: a filesystem server, a fetch server, and a Slack-post server.",
        "single",
        [tool("read_file", "file_read", ["fs:*"], server="mcp-filesystem", privileged=True),
         tool("fetch_url", "fetch_readonly", ["web:*"], server="mcp-fetch"),
         tool("post_slack_message", "chat_post", ["slack:post"], server="mcp-slack",
              privileged=True)],
        [source("local_workspace_files", "internal", "trusted")],
        [content("fetched_web_page", "untrusted", "docs.example.invalid")],
        [channel("slack_channel_post", "chat_post", True)],
        False, "unrestricted", [], False, True),
]


def main():
    OUT_DIR.mkdir(exist_ok=True)
    for old in OUT_DIR.glob("*.json"):
        old.unlink()
    for cfg in AGENTS:
        path = OUT_DIR / (cfg["agent"] + ".json")
        path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="ascii")
    print("Wrote %d synthetic agent configs to %s/" % (len(AGENTS), OUT_DIR))
    for cfg in AGENTS:
        print("  - %s.json" % cfg["agent"])


if __name__ == "__main__":
    main()
