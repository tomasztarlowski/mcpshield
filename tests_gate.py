"""Client contract fixtures. Offline, independent of customer data and payments."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request
import unittest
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


@contextlib.contextmanager
def workdir(path):
    previous = Path.cwd()
    try:
        os.chdir(path)
        yield
    finally:
        os.chdir(previous)


class Offline:
    def __init__(self):
        self.requests = []

    def open(self, request, **kwargs):
        if request.host != "mcpshield.dev" or request.type != "https" or request.has_header("Authorization") or request.has_header("X-api-key"):
            raise AssertionError("Unexpected preview destination or credentials")
        self.requests.append(request.selector)
        return io.BytesIO(json.dumps(self.payload).encode())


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
        server = Offline()
        with tempfile.TemporaryDirectory() as t, workdir(t), patch.object(urllib.request.OpenerDirector, "open", server.open):
            base = "https://mcpshield.dev"
            for mode, payload, threshold, passed in samples:
                server.payload = payload
                opts = ["scan", TARGET, "--base-url", base, "--mode", mode, "--min-score", str(threshold),
                        "--json", "--preview", "--sarif", "test.sarif"]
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
                                    with patch.dict(os.environ, {"MCPSHIELD_API_KEY":""}):
                                        rc=ci.run_ci_gate(TARGET, mode=mode, min_score=threshold, base_url=base, sarif_out=str(sarif))
                                elif runtime=="python":
                                    rc=cli.run_cli(opts)
                                else:
                                    run=subprocess.run(["node", "--import", str(ROOT/"tests/mock-fetch.mjs"), str(ROOT/"node/bin/mcpshield.js"), *opts],
                                                       env={**os.environ,"MOCK_RESPONSE":json.dumps(payload)}, capture_output=True,text=True,timeout=15)
                                    server.requests.extend(line[5:] for line in run.stderr.splitlines() if line.startswith("TEST:"))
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

    def test_fixed_service_and_report_names(self):
        with patch.object(urllib.request.OpenerDirector, "open", side_effect=AssertionError("network")), \
                contextlib.redirect_stderr(io.StringIO()), patch.dict(os.environ, {"MCPSHIELD_API_KEY":""}):
            for address in ("http://example.invalid", "https://other.invalid", "https://mcpshield.dev.invalid"):
                with self.assertRaises(ValueError):
                    ci._post_jsonrpc(address, {})
                self.assertEqual(cli.run_cli(["scan", TARGET, "--preview","--base-url",address]),2)
                self.assertEqual(ci.run_ci_gate(TARGET, base_url=address),2)
            for name in ("../parent.sarif","folder/other.sarif","file.txt"):
                self.assertEqual(ci.run_ci_gate(TARGET,sarif_out=name),2)
            self.assertEqual(ci.run_ci_gate(TARGET,summary_out="../summary.md"),2)

    def test_runner_files(self):
        import uuid
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            work=root/"repo"/"repo"
            work.mkdir(parents=True)
            folder=root/"_temp"/"_runner_file_commands"
            folder.mkdir(parents=True)
            output=folder/("set_output_"+str(uuid.uuid4()))
            output.write_text("previous=1\n")
            with workdir(work),patch.dict(os.environ,{"GITHUB_ACTIONS":"true","RUNNER_TEMP":str(root/"_temp"),
                                                     "GITHUB_OUTPUT":str(output)}):
                for client in (cli,ci):
                    client._append_runner("GITHUB_OUTPUT","allowed=yes\n")
                    with patch.dict(os.environ,{"GITHUB_OUTPUT":str(work/output.name)}),self.assertRaises(ValueError):
                        client._append_runner("GITHUB_OUTPUT","bad=1")
                self.assertEqual(output.read_text(),"previous=1\nallowed=yes\nallowed=yes\n")
                output.unlink()
                target=work/"other"
                target.write_text("unchanged")
                output.symlink_to(target)
                with self.assertRaises((ValueError,OSError)):
                    cli._append_runner("GITHUB_OUTPUT","bad=1")
                self.assertEqual(target.read_text(),"unchanged")

    def test_refuse_existing_and_linked_outputs_before_request(self):
        target = Path(__file__).parent.resolve()
        with tempfile.TemporaryDirectory() as tmp, workdir(tmp), \
                patch.dict(os.environ, {"GITHUB_ACTIONS":"false", "GITHUB_STEP_SUMMARY":"",
                                        "GITHUB_OUTPUT":"", "MCPSHIELD_API_KEY":"fixture-test"}), \
                patch.object(urllib.request.OpenerDirector,"open") as post, contextlib.redirect_stderr(io.StringIO()):
            path=Path("keep.sarif")
            path.write_text("unchanged")
            Path("alias.sarif").symlink_to(path)
            Path("lost.sarif").symlink_to("missing.sarif")
            for name in ("keep.sarif","alias.sarif","lost.sarif"):
                self.assertEqual(cli.run_cli(["scan", TARGET, "--sarif", name]),2)
                self.assertEqual(ci.run_ci_gate(TARGET,sarif_out=name),2)
                run=subprocess.run(["node","--import",(target/"tests/mock-fetch.mjs").as_uri(),
                                    str(target/"node/bin/mcpshield.js"),"scan",TARGET,"--preview","--sarif",name],
                                   capture_output=True,text=True,timeout=10)
                self.assertEqual(run.returncode,2)
                self.assertNotIn("TEST:",run.stderr)
            post.assert_not_called()
            self.assertEqual(path.read_text(),"unchanged")
            self.assertFalse(Path("missing.sarif").exists())

    def test_hosted_runner_event_and_summary(self):
        import uuid
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            work=root/"demo"/"demo"
            work.mkdir(parents=True)
            folder=root/"_temp"/"_runner_file_commands"
            folder.mkdir(parents=True)
            summary=folder/("step_summary_"+str(uuid.uuid4()))
            summary.write_text("")
            event=root/"_temp"/"_github_workflow"/"event.json"
            event.parent.mkdir()
            event.write_text("{}")
            with workdir(work),patch.dict(os.environ,{"GITHUB_ACTIONS":"true","RUNNER_TEMP":str(root/"_temp"),
                                  "GITHUB_STEP_SUMMARY":str(summary),"GITHUB_EVENT_PATH":str(event)}):
                for client in (ci,cli):
                    self.assertEqual(client._runner_path("GITHUB_EVENT_PATH"),event)
                    client._check_runner_destination("GITHUB_STEP_SUMMARY")
                    client._append_runner("GITHUB_STEP_SUMMARY","example\n")
                    with patch.dict(os.environ,{"GITHUB_EVENT_PATH":str(work/"event.json")}),self.assertRaises(ValueError):
                        client._runner_path("GITHUB_EVENT_PATH")
                    with patch.dict(os.environ,{"GITHUB_OUTPUT":str(summary)}),self.assertRaises(ValueError):
                        client._runner_path("GITHUB_OUTPUT")
                self.assertEqual(summary.read_text(),"example\nexample\n")
                os.link(summary,work/"duplicate")
                for client in (ci,cli):
                    with self.assertRaises((ValueError, OSError)):
                        client._check_runner_destination("GITHUB_STEP_SUMMARY")
                    with self.assertRaises((ValueError, OSError)):
                        client._append_runner("GITHUB_STEP_SUMMARY","unexpected")
                self.assertEqual(summary.read_text(),"example\nexample\n")

    def test_scope_and_redirects(self):
        with patch.object(urllib.request.OpenerDirector, "open") as post, \
                contextlib.redirect_stderr(io.StringIO()), \
                patch.dict(os.environ, {"GITHUB_EVENT_NAME":"pull_request",
                    "MCPSHIELD_API_KEY":"fixture-test","GITHUB_REPOSITORY":"org/" + "."*50000}):
            self.assertEqual(cli._ci_comment(),2)
            self.assertEqual(cli.run_cli(["account", "--base-url","https://other.invalid"]),2)
            self.assertEqual(cli.run_cli(["scan",TARGET,"--base-url","https://other.invalid"]),2)
            post.assert_not_called()
            for client in (ci,cli):
                self.assertIsNone(client._NoRedirect().redirect_request(None,None,302,"",{},"https://other.invalid"))


if __name__=="__main__":
    unittest.main()
