"""End-to-end CLI, SARIF 2.1.0 schema, and live local HTTP server scan tests."""

import http.server
import json
import socketserver
import threading
from pathlib import Path

from donor_shield.cli import main


def test_cli_demo_generates_valid_sarif_2_1_0(tmp_path: Path):
    out_sarif = tmp_path / "demo.sarif"
    rc = main(["demo", "--examples-dir", "examples", "--format", "sarif", "-o", str(out_sarif)])
    assert rc == 0
    doc = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Donor-Shield Commons"
    assert len(run["tool"]["driver"]["rules"]) >= 8
    assert len(run["results"]) >= 10
    for r in run["results"]:
        assert r["ruleId"].startswith("DSC-")
        assert r["level"] in ("error", "warning", "note")
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_cli_demo_generates_standalone_html(tmp_path: Path):
    out_html = tmp_path / "demo.html"
    rc = main(["demo", "--examples-dir", "examples", "--format", "html", "-o", str(out_html)])
    assert rc == 0
    content = out_html.read_text(encoding="utf-8")
    assert "Donor-Shield Commons Security Attestation" in content
    assert "DSC-PCI-003" in content
    assert "DSC-AI-001" in content


def test_cli_live_scan_against_local_test_server(tmp_path: Path):
    class MockNGOHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.env":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"DB_PASSWORD=synthetic_test_only\nAPP_KEY=base64:test")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "nginx/1.18.0")
            self.send_header("Set-Cookie", "wp_session=abc; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><body><form action='http://donate.local/go'><input name='card_number'></form></body></html>")

        def log_message(self, format, *args):  # noqa: A002
            return

    server = socketserver.TCPServer(("127.0.0.1", 0), MockNGOHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        out_json = tmp_path / "live.json"
        rc = main(
            [
                "scan",
                f"http://127.0.0.1:{port}",
                "--skip-dns",
                "--format",
                "json",
                "-o",
                str(out_json),
            ]
        )
        assert rc == 0
        data = json.loads(out_json.read_text(encoding="utf-8"))
        rids = {f["rule_id"] for f in data["findings"]}
        assert "DSC-TLS-001" in rids  # plain HTTP
        assert "DSC-PAY-001" in rids  # exposed /.env!
        assert "DSC-PCI-003" in rids  # raw card_number
    finally:
        server.shutdown()
        server.server_close()


def test_cli_lock_create_and_verify(tmp_path: Path):
    sample = tmp_path / "workflow.json"
    sample.write_text('{"model":"pinned-v1"}', encoding="utf-8")
    lockfile = tmp_path / "donor-shield.lock.json"

    assert main(["lock", str(sample), "--lockfile", str(lockfile)]) == 0
    assert main(["lock", "--verify", "--lockfile", str(lockfile)]) == 0

    sample.write_text('{"model":"drifted-v2"}', encoding="utf-8")
    assert main(["lock", "--verify", "--lockfile", str(lockfile)]) == 1
