"""Pytest fixtures: point the server at a throwaway DB before it is imported."""

import os
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

# The server module creates the schema at import time from DB_PATH. Point it at
# a temp file so importing it never touches /data or a real cache. Set before
# any test imports mcp_threatintel.server.
_TMP_DB = os.path.join(tempfile.gettempdir(), "mcp_threatintel_test.db")
os.environ.setdefault("DB_PATH", _TMP_DB)

# The server module also builds its auth provider at import time, and over HTTP
# (its default transport) it refuses to load without a bearer token. Give the
# suite an explicit fake one, so the module every test imports has the shape a
# deployment has: auth on. Never inherit this from the calling shell. Tests
# that need another configuration reload the module under their own
# environment (see test_auth_required.py).
for _name in ("MCP_THREATINTEL_AUTH_TOKEN", "MCP_AUTH_REQUIRED", "MCP_TRANSPORT"):
    os.environ.pop(_name, None)
os.environ["MCP_AUTH_TOKEN"] = "test-token-not-a-secret"


URLHAUS_HEADER = (
    "################################################################\r\n"
    "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #\r\n"
    "################################################################\r\n"
    "#\r\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\r\n"
)


def urlhaus_row(n, url, age_days):
    added = datetime.now(timezone.utc) - timedelta(days=age_days)
    return (
        f'"{n}","{added:%Y-%m-%d %H:%M:%S}","{url}","online","None","malware_download",'
        f'"elf,Mozi","https://urlhaus.abuse.ch/url/{n}/","someone"\r\n'
    )


def urlhaus_rows(count=61, newest_days=0.0, oldest_days=30.0):
    """Synthetic export rows, newest first, spread evenly over the span."""
    step = (oldest_days - newest_days) / max(count - 1, 1)
    return [urlhaus_row(n, f"http://h{n}.example/a,b", newest_days + n * step) for n in range(count)]


def urlhaus_export(extra="", **span):
    return (URLHAUS_HEADER + extra + "".join(urlhaus_rows(**span))).encode()


BAZAAR_HEADER = (
    "################################################################\r\n"
    "# MalwareBazaar recent malware samples (CSV)                   #\r\n"
    "################################################################\r\n"
    "#\r\n"
    '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess",'
    '"mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"\r\n'
)


def bazaar_row(n, age_hours, sha256=None):
    added = datetime.now(timezone.utc) - timedelta(hours=age_hours)
    return (
        f'"{added:%Y-%m-%d %H:%M:%S}", "{sha256 or f"{n:064x}"}", "{n:032x}", "{n:040x}", "someone", "a, b.exe", "exe", '
        '"application/x-dosexec", "Mozi", "n/a", "12.50", "n/a", "3:abc:def", "n/a"\r\n'
    )


def bazaar_export(extra="", count=97, newest_hours=0.0, oldest_hours=47.9):
    """A synthetic export, newest first, spread evenly over the span."""
    step = (oldest_hours - newest_hours) / max(count - 1, 1)
    rows = (bazaar_row(n, newest_hours + n * step) for n in range(1, count))
    return (BAZAAR_HEADER + bazaar_row(0, newest_hours) + extra + "".join(rows)).encode()


@pytest.fixture()
def upstream(monkeypatch):
    """Route every client through ``state["handler"]`` and record the requests."""
    from mcp_threatintel import poller
    from mcp_threatintel.clients.base import BaseClient

    state = {"requests": []}

    def dispatch(request):
        state["requests"].append(request)
        return state["handler"](request)

    original = BaseClient.__init__

    def init(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self._rate_limit_delay = 0
        self._client = httpx.AsyncClient(transport=httpx.MockTransport(dispatch))

    monkeypatch.setattr(BaseClient, "__init__", init)
    monkeypatch.setenv("OTX_API_KEY", "k")
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", "k")
    monkeypatch.setattr(poller, "EXPORT_MIN_INTERVAL", timedelta(0))
    return state


#: The key that no output may hold.
KEY = "canary-key-5f1d"


@pytest.fixture()
def abuse(monkeypatch):
    """The stand-in. ``state["answer"]`` writes the reply, and ``state["api"]`` the one to a POST."""
    from mcp_threatintel import poller
    from mcp_threatintel.clients.base import BaseClient

    state = {"paths": [], "posts": [], "api": _send(b"", 500)}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            state["paths"].append(self.path)
            try:
                state["answer"](self)
            except OSError:
                pass  # The client hung up, which some tests want.

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            state["posts"].append((self.path, self.headers["Auth-Key"], body))
            try:
                state["api"](self)
            except OSError:
                pass

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{httpd.server_port}"
    original = BaseClient.__init__

    def init(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.base_url = state["url"]

    monkeypatch.setattr(BaseClient, "__init__", init)
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", KEY)
    monkeypatch.setattr(poller, "EXPORT_MIN_INTERVAL", timedelta(0))
    yield state
    httpd.shutdown()
    httpd.server_close()


def _send(body, code=200, declared=None, headers=()):
    """``declared`` is the Content-Length. 0 sends none, so the end is not marked."""

    def answer(handler):
        handler.send_response(code)
        for name, value in headers:
            handler.send_header(name, value)
        if declared != 0:
            handler.send_header("Content-Length", str(declared or len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return answer


def _redirect(handler):
    _send(b"", 302, headers=[("Location", f"{handler.path}?again")])(handler)


def _drop(handler):
    handler.connection.close()


def _echo(handler):
    _send(f"<p>bad key in {handler.path}</p>".encode())(handler)
