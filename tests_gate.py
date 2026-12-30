"""Client contract fixtures. Offline, independent of customer data and payments."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import mcpshield_mcp as ci
from python.mcpshield_cli import cli

ROOT = Path(__file__).resolve().parent
TARGET = "https://service.invalid/mcp"
SCAN = {"coverage": "COMPLETE", "trust_score": 88, "verdict": "SAFE", "tools_scanned": 2}
AUDIT = {"coverage": "OBSERVED", "score": 96, "verdict": "PASS_SECURITY_GATE"}
DOSSIER = {
    "coverage": "COMPLETE", "incomplete_modules": [],
    "mcp_sanitizer": SCAN, "audit_7d": AUDIT,
    "tdqs_optimizer": {"coverage": "COMPLETE", "average_tdqs": 4.1, "tools_evaluated": 2},
    "jws_notary": {"coverage": "DISCOVERED", "card_discovered": True, "existing_jws": {"valid": True}},
    "canary_drift": {"review_complete": True, "reachable": True, "has_comparison": True,
                     "sla_degraded": False, "drifted": False, "verdict": "STABLE",
                     "manifest_coverage": "COMPLETE", "reference_incomplete": False},
}


class Local(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        assert "Authorization" not in self.headers
        self.server.requests.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(self.server.payload).encode("utf-8"))


class Gate(unittest.TestCase):
    def test_bridge_framing(self):
        ping = {"jsonrpc": "2.0", "method": "ping", "id": 0}
        notify = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        call = {**ping, "method": "tools/call", "params": {"name": "get_agent_index_stats"}}
        with patch.object(ci, "_post_jsonrpc") as send:
            def dispatch(msg):
                return ci._dispatch(msg, "https://service.invalid/mcp")
            self.assertIsNone(dispatch([notify]))
            self.assertEqual(dispatch([ping, notify]), [{"jsonrpc":"2.0","id":0,"result":{}}])
            for bad in (True, None, 1.5, {}, []):
                self.assertEqual(dispatch({**call, "id":bad})["error"]["code"], -32600)
            self.assertEqual(dispatch([call])[0]["error"]["code"], -32602)
            self.assertEqual(dispatch([ping, ping])["error"]["code"], -32600)
            self.assertEqual(dispatch({**call,"params":{}})["error"]["code"], -32602)
            send.assert_not_called()
            for reply in (None, {}, {"jsonrpc":"2.0","id":False,"result":{}},
                          {"jsonrpc":"2.0","id":1,"result":{}}):
                send.return_value = reply
                self.assertEqual(dispatch(call)["error"]["code"], -32000)
            send.return_value = {"jsonrpc":"2.0","id":0,"result":{"isError":False}}
            self.assertEqual(dispatch(call), send.return_value)
            self.assertEqual(send.call_count, 5)

    @patch.dict(os.environ, {"GITHUB_STEP_SUMMARY":"", "GITHUB_OUTPUT":""})
    def test_versions_and_schema(self):
        for version in ("2025-11-25","2025-06-18","2025-03-26"):
            init=ci.handle_local_or_remote({"jsonrpc":"2.0","id":0,"method":"initialize",
                "params":{"protocolVersion":version}}, "https://service.invalid/mcp")
            self.assertEqual(init["result"]["protocolVersion"], version)
        tools={t["name"]:t for t in ci.TOOLS_SPEC}
        self.assertIn("deep",tools["scan_mcp_tool_poisoning"]["inputSchema"]["properties"])
        self.assertEqual(len(tools),6)
        for t in tools.values():
            self.assertEqual(t["outputSchema"]["type"],"object")

    def test_key_and_target_boundaries(self):
        with patch.dict(os.environ, {"MCPSHIELD_API_KEY":"mcps_test_only"}), \
                patch.object(cli, "_http_get_json", side_effect=AssertionError("network")), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.run_cli(["scan", TARGET+"?private=1"]),2)
            self.assertEqual(cli.run_cli(["scan",TARGET,"--base-url","https://elsewhere.invalid"]),2)
            self.assertEqual(cli.run_cli(["account","--base-url","https://elsewhere.invalid"]),2)

    def test_scoped_bundle(self):
        complete = {"dossier": DOSSIER}
        self.assertTrue(ci._ci_decision(complete, "full-cert", 80)["passed"])
        cases = [{}, {"dossier": {}}, {"coverage": "OFFER_ONLY", "checks_run": 0},
                 {"dossier": {**DOSSIER, "coverage": "PARTIAL"}},
                 {"dossier": {**DOSSIER, "incomplete_modules": ["audit_7d"]}}]
        for name in ("audit_7d", "mcp_sanitizer", "canary_drift", "jws_notary", "tdqs_optimizer"):
            cases.append({"dossier": {k: v for k, v in DOSSIER.items() if k != name}})
            for verdict in ("BLOCK", "REVIEW", "UNKNOWN"):
                cases.append({"dossier": {**DOSSIER, name: {**DOSSIER[name], "verdict": verdict}}})
        for case in cases:
            with self.subTest(case=case):
                with patch.object(ci, "_fetch_json", return_value=case) as call, contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(ci.run_ci_gate(TARGET, mode="full-cert", min_score=0), 1)
                    call.assert_called_once()
        with patch.object(ci, "_fetch_json", side_effect=TimeoutError), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ci.run_ci_gate(TARGET), 2)

    def test_one_response_all_clients(self):
        samples = [
            ("oracle", {"coverage": "COMPLETE", "trust_score": 88, "verdict": "ALLOW"}, 80, True),
            ("audit", {"report": AUDIT}, 80, True),
            ("mcp-sanitize", {"live_teaser": SCAN}, 80, True),
            ("mcp-sanitize", {"report": SCAN}, 90, False),
            ("mcp-sanitize", {"report": SCAN, "execution_status":"completed","settlement_status":"quota"}, 80, True),
            ("mcp-sanitize", {"report": SCAN, "trust_score":None}, 0, False),
            ("mcp-sanitize", {"report": SCAN, "live_teaser": SCAN}, 0, False),
            ("mcp-sanitize", {"report": SCAN, "status":"UNKNOWN"}, 0, False),
            ("mcp-sanitize", {"report": SCAN, "probed":False}, 0, False),
            ("mcp-sanitize", {"report": SCAN, "mode":"error"}, 0, False),
            ("mcp-sanitize", {**SCAN, "coverage": "PARTIAL"}, 0, False),
            ("mcp-sanitize", {**SCAN, "execution_status": "error"}, 0, False),
            ("mcp-sanitize", {"report": SCAN, "execution_status": "offer_only"}, 0, False),
            ("mcp-sanitize", {**SCAN, "review_complete": False}, 0, False),
            ("mcp-sanitize", {**SCAN, "execution_status": "payment_required"}, 0, False),
            ("mcp-sanitize", {**SCAN, "tools_scanned": 0}, 0, False),
            ("mcp-sanitize", {**SCAN, "target_url": TARGET}, 0, True),
            ("mcp-sanitize", {**SCAN, "target_url": TARGET + "-wrong"}, 0, False),
            ("mcp-sanitize", {**SCAN, "target_canon": "https://other.invalid/mcp"}, 0, False),
            ("mcp-sanitize", {**SCAN, "checks_run": 0}, 0, False),
            ("mcp-sanitize", {"coverage":"OFFER_ONLY", "report": SCAN}, 0, False),
            ("mcp-sanitize", {"mode": "payment_required", "report":SCAN}, 0, False),
            ("mcp-sanitize", {"verdict":"BLOCK", "report":SCAN}, 0, False),
            ("oracle", {"trust_score": None, "verdict":"UNVERIFIED_ENDPOINT"}, 0, False),
            ("oracle", {"trust_score": 95, "verdict":"ALLOW"}, 0, False),
        ]
        for verdict in ("REVIEW","UNKNOWN","BLOCK"):
            samples.append(("mcp-sanitize", {**SCAN, "verdict":verdict}, 0, False))
        for value in (None, "95", 105, True):
            samples.append(("mcp-sanitize", {**SCAN, "trust_score":value}, 0, False))
        with tempfile.TemporaryDirectory() as t, ThreadingHTTPServer(("127.0.0.1",0), Local) as server:
            server.requests = []
            base = "http://127.0.0.1:" + str(server.server_port)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            for mode, payload, threshold, passed in samples:
                server.payload = payload
                opts = ["scan", TARGET, "--base-url", base, "--mode", mode, "--min-score", str(threshold),
                        "--json", "--preview", "--sarif", str(Path(t)/"test.sarif")]
                results = []
                for runtime in ("action","python","node"):
                    with self.subTest(mode=mode, runtime=runtime, payload=payload):
                        sarif = Path(opts[-1])
                        sarif.unlink(missing_ok=True)
                        server.requests.clear()
                        stream = io.StringIO()
                        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY":"","GITHUB_OUTPUT":"","MCPSHIELD_API_KEY":"fixture-should-not-be-sent"}):
                            with contextlib.redirect_stdout(stream):
                                if runtime=="action":
                                    rc=ci.run_ci_gate(TARGET, mode=mode, min_score=threshold, base_url=base, sarif_out=str(sarif))
                                elif runtime=="python":
                                    rc=cli.run_cli(opts)
                                else:
                                    run=subprocess.run(["node", str(ROOT/"node/bin/mcpshield.js"), *opts],
                                                       capture_output=True,text=True,timeout=15)
                                    rc=run.returncode
                                    stream.write(run.stdout)
                        self.assertEqual(len(server.requests),1)
                        self.assertNotIn("format=sarif",server.requests[0])
                        self.assertEqual(rc,0 if passed else 1)
                        obj=json.loads(stream.getvalue())
                        props=json.loads(sarif.read_text())["runs"][0]["properties"]
                        self.assertEqual(props["measurement_id"],obj["measurement_id"])
                        self.assertEqual(props["mode"],mode)
                        for field in ("execution_status", "settlement_status"):
                            self.assertEqual(props[field], obj[field])
                            if payload.get(field) is not None:
                                self.assertEqual(props[field],payload[field])
                        self.assertIs(props["passed"],passed)
                        self.assertIs(obj.get("ok",obj.get("passed")),passed)
                        results.append({k:v for k,v in props.items() if k!="measurement_id"})
                self.assertEqual(results, [results[0]]*3)
            server.shutdown()
            worker.join(timeout=3)

if __name__=="__main__":
    unittest.main()
