"""Program-aware, bounded bug-bounty observations.

Policies are deliberately implemented as allowlists. A profile being present here
does not replace the researcher's duty to re-read the live program policy.
"""
from urllib.parse import urlsplit, urlunsplit
import json

import requests

from api_scanner import scan_api
from target_safety import bounded_observation, validate_outbound_url


POLICY_CHECKED_ON = "2026-09-18"
ARC_RPC_HOSTS = {"rpc.testnet.arc.network", "rpc.drpc.testnet.arc.network"}
ARC_READ_ONLY_METHODS = ("eth_chainId", "net_version", "web3_clientVersion", "eth_blockNumber")
KONG_EXACT_HOSTS = {
    "konghq.com", "developer.konghq.com", "app.insomnia.rest",
    "us.identity.konghq.com", "cloud.konghq.com",
}

PROGRAMS = {
    "kong": {
        "name": "Kong HackerOne",
        "mode": "One unauthenticated GET",
        "target_hint": "https://konghq.com",
        "scope_note": "Only the explicitly allowlisted Kong web/API hosts are accepted.",
    },
    "arc_rpc": {
        "name": "Arc testnet RPC",
        "mode": "Four read-only JSON-RPC calls",
        "target_hint": "https://rpc.testnet.arc.network",
        "scope_note": "Only Arc's two testnet RPC endpoints are accepted; mainnet is blocked.",
    },
}


def _normalized_https_target(target):
    value = target.strip()
    if not value or any(character.isspace() or ord(character) < 32 for character in value):
        raise ValueError("Enter a valid in-scope HTTPS target without spaces or control characters.")
    if "://" not in value:
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise ValueError("Enter a valid in-scope HTTPS target without embedded credentials.") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or port not in (None, 443) or parsed.fragment):
        raise ValueError("Bug-bounty profiles require an HTTPS URL on port 443 without credentials or a fragment.")
    normalized = urlunsplit(("https", parsed.netloc, parsed.path or "", parsed.query, ""))
    validate_outbound_url(normalized)
    return normalized, parsed.hostname.casefold()


def _kong_host_allowed(hostname):
    return hostname in KONG_EXACT_HOSTS or hostname.endswith(".api.konghq.com")


def validate_program_target(program_id, target):
    """Return a normalized target only when the selected policy explicitly allows it."""
    if program_id not in PROGRAMS:
        raise ValueError("Choose a supported bug-bounty program profile.")
    normalized, hostname = _normalized_https_target(target)
    parsed = urlsplit(normalized)
    if program_id == "kong":
        if not _kong_host_allowed(hostname):
            raise ValueError("This hostname is not on SentinelAI's Kong allowlist. No request was sent.")
    elif program_id == "arc_rpc":
        if hostname not in ARC_RPC_HOSTS or parsed.path not in ("", "/") or parsed.query:
            raise ValueError("Arc automation is restricted to the exact testnet RPC endpoints. No request was sent.")
        normalized = f"https://{hostname}"
    return normalized


def _base_result(program_id, target):
    program = PROGRAMS[program_id]
    return {
        "scan_type": "bounty",
        "program_id": program_id,
        "program": program["name"],
        "policy_checked_on": POLICY_CHECKED_ON,
        "target": target,
        "score": None,
        "rating": "Observations only — manual validation required",
        "submission_status": "Not submission-ready",
        "findings": [],
    }


def _scan_kong(target):
    # Reuse the existing single-GET scanner only after the program allowlist passes.
    observed = scan_api(target)
    result = _base_result("kong", observed["target"])
    for finding in observed["findings"]:
        finding["classification"] = "Observation"
    result.update({
        "final_url": observed["final_url"],
        "status_code": observed["status_code"],
        "content_type": observed["content_type"],
        "server": "Not collected",
        "header_groups": observed["header_groups"],
        "findings": observed["findings"],
        "summary": {
            "Program": PROGRAMS["kong"]["name"],
            "Target": observed["target"],
            "Requests": "1 GET",
            "Classification": "Observations only",
        },
    })
    return result


def _safe_json_value(value):
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return bounded_observation(text, 2048)


def _scan_arc_rpc(target):
    result = _base_result("arc_rpc", target)
    evidence = []
    try:
        with requests.Session() as session:
            session.trust_env = False
            for request_id, method in enumerate(ARC_READ_ONLY_METHODS, start=1):
                # Revalidate immediately before every outbound request.
                validate_program_target("arc_rpc", target)
                with session.post(
                    target,
                    json={"jsonrpc": "2.0", "id": request_id, "method": method, "params": []},
                    timeout=(5, 10),
                    allow_redirects=False,
                    stream=True,
                    headers={"User-Agent": "SentinelAI-Bounded-Research/0.7", "Accept": "application/json"},
                ) as response:
                    payload = response.raw.read(32_769, decode_content=True)
                    if len(payload) > 32_768:
                        raise ValueError("Arc RPC response exceeded the 32 KiB evidence limit. No result was saved.")
                    try:
                        decoded = json.loads(payload.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        decoded = None
                    rpc_result = decoded.get("result") if isinstance(decoded, dict) else None
                    rpc_error = decoded.get("error") if isinstance(decoded, dict) else None
                    evidence.append({
                        "method": method,
                        "http_status": response.status_code,
                        "rpc_result": _safe_json_value(rpc_result) if rpc_result is not None else "Not returned",
                        "rpc_error": _safe_json_value(rpc_error) if rpc_error is not None else "Not returned",
                    })
    except requests.RequestException:
        raise ValueError("Arc testnet RPC request failed. No result was saved.") from None

    successful = sum(1 for item in evidence if 200 <= item["http_status"] < 300
                     and item["rpc_result"] != "Not returned")
    result.update({
        "rpc_evidence": evidence,
        "summary": {
            "Program": PROGRAMS["arc_rpc"]["name"],
            "Target": target,
            "Requests": str(len(evidence)),
            "Successful read-only calls": f"{successful}/{len(evidence)}",
        },
        "findings": [{
            "name": "Read-only RPC surface",
            "severity": "Info",
            "status": "Observed",
            "classification": "Observation",
            "description": f"{successful} of {len(evidence)} allowlisted read-only methods returned a result. Public RPC availability is not itself a vulnerability.",
            "remediation": "Review the recorded method-level evidence. Submit only if separate manual validation proves a policy-eligible security impact.",
        }],
    })
    return result


def scan_bounty(target, program_id):
    normalized = validate_program_target(program_id, target)
    return _scan_kong(normalized) if program_id == "kong" else _scan_arc_rpc(normalized)
