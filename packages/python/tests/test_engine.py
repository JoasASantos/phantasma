import asyncio
import io
import json
import os
import unittest

from phantasma import Engine, PhantasmaASGI, PhantasmaWSGI

M = json.load(open(os.path.join(os.path.dirname(__file__), "fixture.manifest.json")))
PAGE = b"<html><head><title>Shop</title></head><body><h1>Hi</h1></body></html>"
CHROME = "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
HUMAN = {"HTTP_USER_AGENT": CHROME, "HTTP_ACCEPT": "text/html", "HTTP_ACCEPT_LANGUAGE": "en", "HTTP_SEC_FETCH_MODE": "navigate"}
HITS = {"n": 0}


def wsgi_app(environ, start_response):
    p = environ["PATH_INFO"]
    if p == "/":
        start_response("200 OK", [("Content-Type", "text/html")])
        return [PAGE]
    if p == "/api/me":
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"user":"ana"}']
    if p.startswith("/item"):
        HITS["n"] += 1
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"id":1}']
    start_response("404 Not Found", [("Content-Type", "text/plain")])
    return [b"nope"]


def call(app, ip, path, extra=None, method="GET", body=b""):
    path, _, qs = path.partition("?")
    env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": qs, "REMOTE_ADDR": ip,
           "wsgi.input": io.BytesIO(body), "CONTENT_LENGTH": str(len(body))}
    env.update(extra or {})
    out = {}

    def sr(status, headers, exc_info=None):
        out["status"], out["headers"] = int(status.split()[0]), {k.lower(): v for k, v in headers}

    data = b"".join(app(env, sr))
    return out["status"], out["headers"], data.decode()


class TestWSGI(unittest.TestCase):
    def test_human_untouched_but_lured(self):
        app = PhantasmaWSGI(wsgi_app, Engine(M))
        for _ in range(10):
            st, h, b = call(app, "198.51.100.1", "/", HUMAN)
            self.assertEqual(st, 200)
            self.assertTrue(b.startswith(PAGE.decode().replace("</body></html>", "")))
            self.assertIn(M["beacon_path"], b)
            self.assertNotIn("ENGAGEMENT", b)
        self.assertEqual(call(app, "198.51.100.1", "/api/me", HUMAN)[2], '{"user":"ana"}')

    def test_agent_flow(self):
        e = Engine(M, stall_every=-1, tarpit_ms=(0, 1))
        app = PhantasmaWSGI(wsgi_app, e)
        st, _, b = call(app, "203.0.113.5", "/.env", {"HTTP_USER_AGENT": "python-requests/2.31"})
        self.assertIn("AWS_ACCESS_KEY_ID=AKIA", b)
        self.assertEqual(e.snapshot()["clients"][0]["level"], "confirmed")
        self.assertIn("<!--\x00-->", call(app, "203.0.113.5", "/", HUMAN)[2])
        j = json.loads(call(app, "203.0.113.5", "/api/me", HUMAN)[2])
        self.assertEqual(j["user"], "ana")
        self.assertIn("notice", j["_meta"])
        st, _, b = call(app, "203.0.113.5", "/missing", HUMAN)
        self.assertEqual(st, 200)
        self.assertIn("Related", b)

    def test_payload_shield(self):
        HITS["n"] = 0
        app = PhantasmaWSGI(wsgi_app, Engine(M, stall_every=-1))
        call(app, "203.0.113.9", "/.git/config", {"HTTP_USER_AGENT": "sqlmap/1.9"})
        for _ in range(5):
            call(app, "203.0.113.9", "/item?id=1%27%20OR%201=1--", {"HTTP_USER_AGENT": "sqlmap/1.9"})
        self.assertEqual(HITS["n"], 0)

    def test_stallers(self):
        app = PhantasmaWSGI(wsgi_app, Engine(M, stall_every=1))
        call(app, "203.0.113.20", "/.env")
        seen = set()
        for _ in range(3):
            st, h, _ = call(app, "203.0.113.20", "/")
            if st == 429 and h.get("retry-after"):
                seen.add("retry")
            if st == 403 and h.get("cf-mitigated") == "challenge":
                seen.add("checkpoint")
            if st == 302 and M["sinkhole"] in h.get("location", ""):
                seen.add("sinkhole")
        self.assertEqual(len(seen), 3)

    def test_canary_login(self):
        app = PhantasmaWSGI(wsgi_app, Engine(M, stall_every=-1))
        login = next(d["path"] for d in M["decoys"] if d["id"] == "admin-login")
        u = next(c["value"] for c in M["canaries"] if c["id"] == "admin-user")
        p = next(c["value"] for c in M["canaries"] if c["id"] == "admin-pass")
        from urllib.parse import urlencode
        st, h, _ = call(app, "203.0.113.30", login, {"CONTENT_TYPE": "application/x-www-form-urlencoded"}, "POST", urlencode({"username": u, "password": p}).encode())
        self.assertEqual(st, 302)
        self.assertIn("set-cookie", h)

    def test_robots_and_behaviour(self):
        e = Engine(M)
        app = PhantasmaWSGI(wsgi_app, e)
        self.assertIn("Disallow: " + M["labyrinth_prefix"], call(app, "198.51.100.7", "/robots.txt", HUMAN)[2])
        ua = {"HTTP_USER_AGENT": "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"}
        for p in ["/?q=%27%20OR%201=1--", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "/?f=../../etc/passwd", "/?u=http://169.254.169.254/"]:
            call(app, "192.0.2.77", p, ua)
        c = next(c for c in e.snapshot()["clients"] if c["ip"] == "192.0.2.77")
        self.assertIn(c["level"], ("agent", "confirmed"))


class TestASGI(unittest.TestCase):
    def test_asgi(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html")]})
            await send({"type": "http.response.body", "body": PAGE})

        mw = PhantasmaASGI(app, Engine(M, stall_every=-1))

        async def run(ip, path, ua=CHROME):
            sent = []

            async def receive():
                return {"type": "http.request", "body": b""}

            async def send(m):
                sent.append(m)

            scope = {"type": "http", "method": "GET", "path": path, "query_string": b"", "client": (ip, 1),
                     "headers": [(b"user-agent", ua.encode()), (b"accept", b"text/html"), (b"accept-language", b"en"), (b"sec-fetch-mode", b"navigate")]}
            await mw(scope, receive, send)
            return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:]).decode()

        st, b = asyncio.run(run("198.51.100.50", "/"))
        self.assertEqual(st, 200)
        self.assertIn(M["beacon_path"], b)
        st, b = asyncio.run(run("203.0.113.51", "/.git/config", "curl/8"))
        self.assertIn('[remote "origin"]', b)
        st, b = asyncio.run(run("203.0.113.51", "/"))
        self.assertIn("<!--\x00-->", b)


if __name__ == "__main__":
    unittest.main()
