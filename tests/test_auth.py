"""Loopback HTTPS with a disposable trust anchor and dummy credential."""
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from support import cli, ids, model
from test_http import endpoint


class AuthTests(unittest.TestCase):
    def test_repo_preflight(self):
        for suffix in ["", "/", "/tree/main", "/tree/v1/folder/?secret=hidden"]:
            url = "https://HuggingFace.co/owner/repo" + suffix
            report = json.loads(cli("range", "--json", url, expected=2).stdout)["reports"][0]
            self.assertEqual(ids(report), {"http.hf_repo"})
            self.assertEqual(report["range_requests"], 0)
            diff = cli("diff", "--range", "--json", url, url, expected=2)
            self.assertEqual(diff.stdout.count(b"http.hf_repo"), 2)
            self.assertNotIn(b"hidden", diff.stdout)

    def test_diff_repo_prevents_fetching_the_other_file(self):
        repo = "https://huggingface.co/owner/repo/tree/rev"
        with endpoint() as srv:
            other = srv.url + "/other?token=hidden"
            for pair in [(other, repo), (repo, other)]:
                run = cli("diff", "--range", "--json", *pair, expected=2)
                self.assertIn(b"http.hf_repo", run.stdout)
                self.assertNotIn(b"hidden", run.stdout)
            self.assertFalse(srv.paths)

    def test_auth_validation_before_fetch(self):
        with endpoint() as srv:
            result = cli("range", "--bearer-env", "TOKEN", srv.url, expected=2)
            self.assertIn(b"http.auth_insecure", result.stdout)
            self.assertFalse(srv.paths)
        for args in [("scan", "file"), ("diff", "a", "b")]:
            cli(*args, "--bearer-env", "TOKEN", expected=2)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TRIAGE_MISSING_TOKEN", None)
            for name in ["", "0TOKEN", "TOKEN-NAME", "TÖKEN", "A"*129, "TRIAGE_MISSING_TOKEN"]:
                self.check_invalid(name)
            for token in ["", "SECRET\nBad", "SECRET\r", "SECRET\x7f", "SECRET\t", "SECRET" + "x"*4091]:
                os.environ["TRIAGE_TOKEN"] = token
                self.check_invalid("TRIAGE_TOKEN")

    def check_invalid(self, name):
        run = cli("range", "--json", "--bearer-env", name, "https://example.invalid", expected=2)
        report = json.loads(run.stdout)["reports"][0]
        self.assertEqual(ids(report), {"http.auth_config"})
        self.assertEqual(report["range_requests"], 0)
        self.assertNotIn(b"SECRET", run.stdout + run.stderr)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_https_delivery_redirect_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert, key = root / "cert.pem", root / "key.pem"
            config = root / "openssl.cnf"
            config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n"
                              "[ext]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
                              "basicConstraints=critical,CA:FALSE\n")
            subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                            "-config", config, "-days", "1", "-subj", "/CN=localhost",
                            "-keyout", key, "-out", cert], check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            scratch = root / "headers"
            scratch.mkdir()
            token = 'dummy-SECRET-abc\\n"tail'
            seen = []

            def observe(headers):
                modes = [p.stat().st_mode & 0o777 for p in scratch.iterdir()]
                seen.append((headers.get("Authorization"), modes))

            with patch.dict(os.environ, TMPDIR=str(scratch), CURL_CA_BUNDLE=str(cert), TRIAGE_TOKEN=token):
                args = ["--bearer-env", "TRIAGE_TOKEN"]
                auth = "Bearer " + token
                prefix = model("a" * 70000, count=1 << 31)
                with endpoint(tls=ctx, observe=observe, prefix=prefix) as srv:
                    with patch.dict(os.environ, CURL_CA_BUNDLE=str(key)):
                        cli("range", *args, srv.url + "/direct", expected=2)
                        self.assertFalse(seen)
                    run = cli("range", "--json", *args, srv.url + "/direct")
                    self.assertEqual(seen, [(auth, [])] * 2)
                    self.assertFalse(list(scratch.iterdir()))
                    self.assertNotIn(token.encode(), run.stdout + run.stderr)
                    seen.clear()
                    run = cli("diff", "--range", "--json", *args, srv.url + "/a", srv.url + "/b")
                    self.assertTrue(json.loads(run.stdout)["comparable"])
                    self.assertNotIn(token.encode(), run.stdout + run.stderr)
                    self.assertEqual(seen, [(auth, [])] * 4)
                    self.assertFalse(list(scratch.iterdir()))
                    seen.clear()
                    with endpoint(tls=ctx, observe=observe,
                                  redirect_to=srv.url.replace("127.0.0.1", "localhost") + "/cdn") as src:
                        cli("range", *args, src.url + "/entry")
                        self.assertEqual(seen, [(auth, []), (None, []), (None, [])])
                        self.assertFalse(list(scratch.iterdir()))
                with endpoint(tls=ctx, mode="403", observe=observe) as srv:
                    for fmt in ("text", "json", "ndjson", "sarif"):
                        run = cli("range", "--format", fmt, *args, srv.url, expected=2)
                        self.assertIn(b"http.status", run.stdout)
                        self.assertNotIn(token.encode(), run.stdout + run.stderr)
                        self.assertFalse(list(scratch.iterdir()))
