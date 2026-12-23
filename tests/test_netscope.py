import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import netscope as ns

class Handler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.paths.append(self.path)
        if self.path == "/broken":
            self.connection.sendall(b"Not HTTP\r\n")
            return
        self.send_response(302 if self.path=="/redirect" else (503 if self.path=="/busy" else 200))
        if self.path=="/redirect": self.send_header("Location","/elsewhere")
        self.end_headers()
    def log_message(self,*args): pass

@contextlib.contextmanager
def server(ctx=None):
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
    httpd.paths = []
    if ctx: httpd.socket = ctx.wrap_socket(httpd.socket,server_side=True)
    thread = threading.Thread(target=httpd.serve_forever,kwargs={"poll_interval":.02},daemon=True)
    thread.start()
    try: yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()

def target(httpd,path="/",scheme="http"):
    return ns.parse_target(f"{scheme}://127.0.0.1:{httpd.server_port}{path}")

class NetScopeTest(unittest.TestCase):
    def test_rejects_unsafe_or_ambiguous_targets(self):
        for bad in ["", "localhost", "ftp://a", "https://x:p@a/","https://a/#","http://a/?secret=1","http://a/\nheader","https://a:0","http://a:99999","http://a:","http://a\\bad","http://a,b","http://[::1]junk","http://a.."]:
            with self.subTest(bad=bad),self.assertRaises(ValueError): ns.parse_target(bad)

    def test_idn_ipv6_and_path(self):
        self.assertEqual(ns.parse_target("https://[::1]:444/a").authority,"[::1]:444")
        t = ns.parse_target("https://例子.test/文件")
        self.assertTrue(t.host.startswith("xn--"))
        self.assertIn("%",t.path)

    def test_limits_before_network(self):
        with patch.object(ns,"resolve",side_effect=AssertionError):
            for n,t in [(0,1),(11,1),(1,float("nan")),(1,0.1),(1,12)]:
                with self.assertRaises(ValueError): ns.run_probe(ns.parse_target("http://test"),n,t)

    def test_live_http_statuses_and_no_redirect(self):
        with server() as s:
            d = ns.run_probe(target(s,"/busy"),2,1,pause=0)
            self.assertEqual([r["status"] for r in d["samples"]],[503,503])
            self.assertEqual(d["samples"][0]["phases"]["tls"],{"state":"na"})
            self.assertNotIn("127.0.0.1",json.dumps(d))
            self.assertNotIn("/busy",json.dumps(d))
            self.assertEqual(ns.run_probe(target(s,"/redirect"),1,1)["samples"][0]["status"],302)
            self.assertEqual(s.paths,["/busy","/busy","/redirect"])

    def test_malformed_status_is_failure(self):
        with server() as s:
            d=ns.run_probe(target(s,"/broken"),1,1,True)
        self.assertEqual(d["host"],"127.0.0.1")
        self.assertNotIn("status",d["samples"][0])
        self.assertEqual(d["samples"][0]["phases"]["http"]["reason"],"protocol")

    def test_dns_failure_skips_other_phases(self):
        with patch.object(ns.socket,"getaddrinfo",side_effect=socket.gaierror()):
            row=ns.run_probe(ns.parse_target("https://local.test"),1,1)["samples"][0]
        self.assertEqual(row["phases"]["dns"]["reason"],"resolve")
        self.assertEqual([row["phases"][p]["state"] for p in ("tcp","tls","http")],["skip"]*3)

    def test_connect_failure_attribution(self):
        with patch.object(ns,"connect",side_effect=ConnectionRefusedError()):
            row=ns.run_probe(ns.parse_target("http://127.0.0.1"),1,1)["samples"][0]
        self.assertEqual(row["phases"]["tcp"]["reason"],"refused")
        self.assertEqual(row["phases"]["http"]["state"],"skip")

    def test_demo_offline_medians_and_report(self):
        data=json.loads((ns.BASE/"examples"/"fixture.json").read_text())
        self.assertEqual(ns.medians(data)["http"],42.8)
        with tempfile.TemporaryDirectory() as t, patch.object(ns.socket,"getaddrinfo",side_effect=AssertionError):
            f=Path(t)/"r.html"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ns.main(["demo","--out",str(f),"--json",str(f.with_suffix(".json"))]),0)
            doc=f.read_text(encoding="utf-8")
            self.assertEqual(doc,(ns.BASE/"examples"/"demo.html").read_text(encoding="utf-8"))
            self.assertIn("25%",doc)
            self.assertIn("示例数据 · 未联网",doc)
            self.assertNotRegex(doc.lower(),r"<script|https?://|\{\{")
            with self.assertRaises(ValueError): ns.save(data,f,None)

    def test_cli_loopback(self):
        with server() as s,tempfile.TemporaryDirectory() as work:
            run=subprocess.run([sys.executable,str(ns.BASE/"netscope.py"),"probe",f"http://127.0.0.1:{s.server_port}/private-label","--samples","1"],cwd=work,capture_output=True,env={**os.environ,"PYTHONIOENCODING":"utf-8"})
            self.assertEqual(run.returncode,0,run.stderr)
            self.assertIn(b"HTTP 200",run.stdout)
            self.assertNotIn(b"private-label",run.stdout)
            self.assertFalse(list(Path(work).iterdir()))

    @unittest.skipUnless(shutil.which("openssl"),"OpenSSL CLI needed only to generate ephemeral test fixture")
    def test_https_trusted_and_untrusted(self):
        with tempfile.TemporaryDirectory() as t:
            cert,key=[Path(t)/k for k in ("cert.pem","key.pem")]
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,digitalSignature,keyEncipherment"],check=True,capture_output=True)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(cert),str(key))
            with server(ctx) as s:
                url=target(s,scheme="https")
                row=ns.run_probe(url,1,1)["samples"][0]
                self.assertEqual(row["phases"]["tls"]["reason"],"certificate")
                self.assertEqual(row["phases"]["http"]["state"],"skip")
                trusted=ssl.create_default_context(cafile=str(cert))
                self.assertEqual(ns.measure(url,1,trusted)["status"],200)
