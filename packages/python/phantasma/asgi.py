"""ASGI middleware: FastAPI, Starlette, Django (ASGI), Quart, Litestar.

    app = PhantasmaASGI(app, Engine.from_file("phantasma.manifest.json"))
"""
from __future__ import annotations

import asyncio
from typing import Callable, Optional

from .core import Engine

_REWRITABLE = ("text/html", "application/json", "text/plain")


class PhantasmaASGI:
    def __init__(self, app, engine: Engine, *, get_ip: Optional[Callable[[dict], str]] = None,
                 body_sample: int = 8192, max_buffer: int = 2 << 20):
        self.app, self.e, self.get_ip = app, engine, get_ip
        self.body_sample, self.max_buffer = body_sample, max_buffer

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        ip = self.get_ip(scope) if self.get_ip else (scope.get("client") or ("", 0))[0]
        method, path = scope["method"], scope.get("path", "/")
        query = scope.get("query_string", b"").decode("latin-1")

        # sample the body without consuming it for the app
        buffered: list = []
        body = b""
        if method not in ("GET", "HEAD"):
            more = True
            while more and len(body) < self.body_sample:
                msg = await receive()
                buffered.append(msg)
                if msg["type"] != "http.request":
                    break
                body += msg.get("body", b"")
                more = msg.get("more_body", False)

        async def replay():
            if buffered:
                return buffered.pop(0)
            return await receive()

        dec = self.e.decide(method, path, query, headers, ip, body[: self.body_sample].decode("utf-8", "replace"))
        if dec["action"] == "respond":
            if dec.get("delay_ms"):
                await asyncio.sleep(dec["delay_ms"] / 1000)
            raw = (dec.get("body") or "").encode()
            hdrs = [(k.encode(), str(v).encode()) for k, v in (dec.get("headers") or {}).items()]
            hdrs.append((b"content-length", str(len(raw)).encode()))
            await send({"type": "http.response.start", "status": dec["status"], "headers": hdrs})
            await send({"type": "http.response.body", "body": raw})
            return

        ua = headers.get("user-agent", "")
        if not (dec.get("inject_html") or dec.get("robots_append") or dec.get("agent")):
            async def observe_send(msg):
                if msg["type"] == "http.response.start":
                    self.e.observe(ip, ua, msg["status"])
                await send(msg)
            return await self.app(scope, replay, observe_send)

        state = {"start": None, "chunks": [], "size": 0, "pass": None}

        async def buf_send(msg):
            if msg["type"] == "http.response.start":
                state["start"] = msg
                self.e.observe(ip, ua, msg["status"])
                h = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in msg.get("headers", [])}
                ct = h.get("content-type", "")
                state["pass"] = bool(h.get("content-encoding")) or (ct != "" and not any(x in ct for x in _REWRITABLE))
                state["h"] = h
                if state["pass"]:
                    await send(msg)
                return
            if msg["type"] != "http.response.body":
                return await send(msg)
            if state["pass"]:
                return await send(msg)
            state["chunks"].append(msg.get("body", b""))
            state["size"] += len(msg.get("body", b""))
            if state["size"] > self.max_buffer:
                state["pass"] = True
                await send(state["start"])
                await send({"type": "http.response.body", "body": b"".join(state["chunks"]), "more_body": msg.get("more_body", False)})
                return
            if msg.get("more_body"):
                return
            raw = b"".join(state["chunks"]).decode("utf-8", "replace")
            status, h, out = self.e.rewrite(dec, state["start"]["status"], state["h"], raw)
            data = out.encode()
            h = {k: v for k, v in h.items() if k != "content-length"}
            hdrs = [(k.encode(), str(v).encode()) for k, v in h.items()] + [(b"content-length", str(len(data)).encode())]
            await send({"type": "http.response.start", "status": status, "headers": hdrs})
            await send({"type": "http.response.body", "body": data})

        await self.app(scope, replay, buf_send)
