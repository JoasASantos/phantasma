"""WSGI middleware: Flask, Django (WSGI), Pyramid, Bottle.

    app.wsgi_app = PhantasmaWSGI(app.wsgi_app, Engine.from_file("phantasma.manifest.json"))
"""
from __future__ import annotations

import io
import time
from typing import Callable, Optional

from .core import Engine

_REWRITABLE = ("text/html", "application/json", "text/plain")


class PhantasmaWSGI:
    def __init__(self, app, engine: Engine, *, get_ip: Optional[Callable[[dict], str]] = None,
                 body_sample: int = 8192, max_buffer: int = 2 << 20):
        self.app, self.e, self.get_ip = app, engine, get_ip
        self.body_sample, self.max_buffer = body_sample, max_buffer

    def __call__(self, environ, start_response):
        headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
        if environ.get("CONTENT_TYPE"):
            headers["content-type"] = environ["CONTENT_TYPE"]
        ip = self.get_ip(environ) if self.get_ip else environ.get("REMOTE_ADDR", "")
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "/")
        query = environ.get("QUERY_STRING", "")
        body = b""
        if method not in ("GET", "HEAD"):
            try:
                length = int(environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                length = 0
            if 0 < length:
                full = environ["wsgi.input"].read(length)
                body = full[: self.body_sample]
                environ["wsgi.input"] = io.BytesIO(full)
        dec = self.e.decide(method, path, query, headers, ip, body.decode("utf-8", "replace"))
        if dec["action"] == "respond":
            if dec.get("delay_ms"):
                time.sleep(dec["delay_ms"] / 1000)
            data = (dec.get("body") or "").encode()
            start_response(f"{dec['status']} X", [(k, str(v)) for k, v in (dec.get("headers") or {}).items()] + [("Content-Length", str(len(data)))])
            return [data]

        ua = headers.get("user-agent", "")
        if not (dec.get("inject_html") or dec.get("robots_append") or dec.get("agent")):
            def observing(status, hdrs, exc_info=None):
                self.e.observe(ip, ua, int(status.split()[0]))
                return start_response(status, hdrs, exc_info)
            return self.app(environ, observing)

        captured = {}

        def capture(status, hdrs, exc_info=None):
            captured["status"], captured["headers"] = status, hdrs
            return lambda b: captured.setdefault("early", []).append(b)

        result = self.app(environ, capture)
        try:
            code = int(captured["status"].split()[0])
            h = {k.lower(): v for k, v in captured["headers"]}
            self.e.observe(ip, ua, code)
            ct = h.get("content-type", "")
            chunks = list(captured.get("early", []))
            if h.get("content-encoding") or (ct and not any(x in ct for x in _REWRITABLE)):
                start_response(captured["status"], captured["headers"])
                return _chain(chunks, result)
            size = sum(len(c) for c in chunks)
            it = iter(result)
            for c in it:
                chunks.append(c)
                size += len(c)
                if size > self.max_buffer:
                    start_response(captured["status"], captured["headers"])
                    return _chain(chunks, it)
            status, nh, out = self.e.rewrite(dec, code, h, b"".join(chunks).decode("utf-8", "replace"))
            data = out.encode()
            nh = [(k, v) for k, v in nh.items() if k != "content-length"] + [("Content-Length", str(len(data)))]
            reason = captured["status"].split(" ", 1)[1] if status == code and " " in captured["status"] else "OK"
            start_response(f"{status} {reason}", nh)
            return [data]
        finally:
            if hasattr(result, "close"):
                result.close()


def _chain(first, rest):
    yield from first
    yield from rest
