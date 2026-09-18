"""Portable assessment reports with observed data kept separate from interpretation."""
import json
import re


def markdown_text(value):
    text = str(value).replace('\n', ' ').replace('\r', ' ')
    return re.sub(r'([\\`*_{}\[\]()<>#+.!|~-])', r'\\\1', text)


def markdown_report(result, scan_id):
    lines = ['# SentinelAI assessment report', '',
             f'Assessment ID: {scan_id}', '',
             'Type: ' + markdown_text(result.get('scan_type', 'website')), '',
             'Target: ' + markdown_text(result['target']), '',
             'Recorded: ' + markdown_text(result.get('scanned_at', 'Not recorded in this legacy result')), '',
             '## Assessment limits', '',
             'This report records automated observations. It does not establish exploitability or certify security. '
             'The website score, when present, is a header checklist score, not a comprehensive risk rating.', '',
             '## Interpretation and next steps', '']
    for finding in result.get('findings', []):
        lines.extend(['### ' + markdown_text(finding['name']), '',
                      markdown_text(finding['description']), '',
                      'Next step: ' + markdown_text(finding['remediation']), ''])
    evidence = json.dumps(result, ensure_ascii=False, indent=2)
    # Untrusted DNS/header values cannot close the fenced evidence block.
    runs = re.findall(r'`+', evidence)
    fence = '`' * max(3, 1 + max((len(x) for x in runs), default=0))
    lines.extend(['## Recorded evidence', '', fence + 'json', evidence, fence, ''])
    return '\n'.join(lines)


def hackerone_report_draft(result, scan_id):
    """Create a factual draft with explicit gaps instead of inventing impact."""
    if result.get("scan_type") != "bounty":
        raise ValueError("HackerOne drafts are available only for bug-bounty safe scans.")
    program = markdown_text(result.get("program", "Unknown program"))
    target = markdown_text(result.get("target", "Unknown target"))
    lines = [
        "# HackerOne report draft — manual validation required", "",
        f"SentinelAI assessment ID: {scan_id}", "",
        f"Program profile: {program}", "",
        f"Asset: {target}", "",
        "Submission status: **NOT READY — no security impact has been proven by this automated scan.**", "",
        "## Title", "", "[Describe the validated vulnerability and affected asset]", "",
        "## Summary", "", "[Explain what is vulnerable, who can exploit it, and the concrete impact.]", "",
        "## Steps to reproduce", "",
        "1. [Add the exact minimal manual reproduction steps.]",
        "2. [Remove secrets, personal data and unnecessary traffic.]",
        "3. [State the observed result and expected secure behavior.]", "",
        "## Impact", "", "[Required: describe demonstrated impact. Do not submit a header-only or scanner-output-only report.]", "",
        "## Automated observations", "",
    ]
    for finding in result.get("findings", []):
        lines.extend([
            "### " + markdown_text(finding.get("name", "Observation")), "",
            "Classification: " + markdown_text(finding.get("classification", "Observation")), "",
            markdown_text(finding.get("description", "")), "",
        ])
    lines.extend([
        "## Scope and safety record", "",
        "Policy snapshot checked: " + markdown_text(result.get("policy_checked_on", "Not recorded")), "",
        "Re-check the live HackerOne policy immediately before testing and submission. Program scope and automation rules can change.", "",
        "## Evidence attachment", "",
        f"Attach the JSON evidence export for SentinelAI assessment {scan_id} only after reviewing it for sensitive data.", "",
    ])
    return "\n".join(lines)
