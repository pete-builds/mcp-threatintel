"""Pytest fixtures: point the server at a throwaway DB before it is imported."""

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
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
    monkeypatch.setattr(poller, "URLHAUS_MIN_INTERVAL", timedelta(0))
    return state
