import io
import json
import unittest
from unittest.mock import patch

import app
from _test_support import csrf_post
from bounty_scanner import ARC_READ_ONLY_METHODS, scan_bounty, validate_program_target
from reporting import hackerone_report_draft


class FakeResponse:
    def __init__(self, method, status=200):
        self.status_code = status
        payload = json.dumps({"jsonrpc": "2.0", "id": 1,
                              "result": "result-for-" + method}).encode()
        self.raw = FakeRaw(payload)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeRaw(io.BytesIO):
    def read(self, size=-1, decode_content=False):
        return super().read(size)


class FakeSession:
    calls = []

    def __init__(self):
        self.trust_env = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def post(self, url, **kwargs):
        method = kwargs["json"]["method"]
        self.calls.append((url, method, kwargs))
        return FakeResponse(method)


class BountyScannerTests(unittest.TestCase):
    def setUp(self):
        FakeSession.calls.clear()

    def test_scope_allowlists_reject_before_network(self):
        for program, target in (
            ("arc_rpc", "https://rpc.arc.network"),
            ("arc_rpc", "https://explorer.arc.io"),
            ("arc_rpc", "https://rpc.testnet.arc.network/admin"),
            ("kong", "https://docs.konghq.com"),
            ("kong", "https://customer.gateways.konghq.com"),
            ("unknown", "https://konghq.com"),
        ):
            with self.subTest(program=program, target=target), self.assertRaises(ValueError):
                validate_program_target(program, target)

    def test_expected_program_assets_are_allowed(self):
        self.assertEqual(validate_program_target("arc_rpc", "rpc.testnet.arc.network"),
                         "https://rpc.testnet.arc.network")
        self.assertEqual(validate_program_target("kong", "https://developer.konghq.com/docs"),
                         "https://developer.konghq.com/docs")
        self.assertEqual(validate_program_target("kong", "https://service.api.konghq.com/v1"),
                         "https://service.api.konghq.com/v1")

    def test_arc_uses_only_fixed_read_only_methods(self):
        with patch("bounty_scanner.requests.Session", FakeSession):
            result = scan_bounty("https://rpc.testnet.arc.network", "arc_rpc")
        self.assertEqual([call[1] for call in FakeSession.calls], list(ARC_READ_ONLY_METHODS))
        self.assertEqual(len(FakeSession.calls), 4)
        self.assertTrue(all(call[2]["allow_redirects"] is False for call in FakeSession.calls))
        self.assertTrue(all(call[2]["stream"] is True for call in FakeSession.calls))
        self.assertEqual(result["submission_status"], "Not submission-ready")
        self.assertEqual(result["findings"][0]["classification"], "Observation")

    def test_kong_scope_check_happens_before_get_scanner(self):
        with patch("bounty_scanner.scan_api") as scan_api:
            with self.assertRaises(ValueError):
                scan_bounty("https://docs.konghq.com", "kong")
            scan_api.assert_not_called()

    def test_hackerone_draft_keeps_impact_as_manual_gap(self):
        result = {
            "scan_type": "bounty", "program": "Arc testnet RPC", "target": "https://rpc.testnet.arc.network",
            "policy_checked_on": "2026-09-18", "findings": [{"name": "RPC", "classification": "Observation",
                                                                 "description": "Read-only response."}],
        }
        draft = hackerone_report_draft(result, 7)
        self.assertIn("NOT READY", draft)
        self.assertIn("manual reproduction", draft)
        self.assertIn("demonstrated impact", draft)
        self.assertNotIn("confirmed vulnerability", draft.lower())

    def test_bounty_route_requires_policy_confirmation_before_scanner(self):
        client = app.app.test_client()
        with patch("app.scan_bounty") as scanner:
            response = csrf_post(client, "/scan", data={"scan_type": "bounty",
                                                         "program_id": "arc_rpc",
                                                         "target": "https://rpc.testnet.arc.network"})
        self.assertEqual(response.status_code, 400)
        scanner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
