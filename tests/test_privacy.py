"""Secrets and personal data stay out of tool schemas, responses and logs.

Every value here is synthetic. No test opens a socket.
"""

import json
import logging
import re
import sys
from pathlib import Path

import httpx
import pytest

from mcp_threatintel import password_check, server
from mcp_threatintel.clients.hibp import HibpClient
from mcp_threatintel.clients.leakcheck import MAX_RECORDS, LeakCheckClient

REPO_ROOT = Path(__file__).resolve().parent.parent

PASSWORD = "synthetic-pw-canary"
HASH = "SYNTHETICHASHCANARY"
EMAIL = "canary.person@example.com"
USERNAME = "canaryuser"


def _wire(client, handler):
    """Answer the client's requests from ``handler`` instead of the network."""
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client._rate_limit_delay = 0
    return client


def _status(code, **kwargs):
    return lambda request: httpx.Response(code, **kwargs)


@pytest.fixture
def leaky(monkeypatch):
    """LeakCheck wired to return every sensitive value it can."""
    record = {
        "source": {"name": "SyntheticBreach", "date": "2020-01"},
        "email": EMAIL,
        "username": USERNAME,
        "password": PASSWORD,
        "hash": HASH,
        "phone": "5550100-canary",
        "fields": ["email", "password"],
    }
    client = _wire(
        LeakCheckClient("k"),
        _status(200, json={"found": 60, "result": [record] * 60}),
    )
    monkeypatch.setattr(server, "_leakcheck", client)


@pytest.mark.parametrize("tool", [server.check_breach, server.check_domain_breaches])
async def test_breach_records_carry_no_exposed_value(leaky, tool):
    raw = await getattr(tool, "fn", tool)("example.com")
    out = json.loads(raw)
    record = out["observations"][0]
    # Positive control: the record really was processed.
    assert record["untrusted_text"]["breach"] == "SyntheticBreach"
    assert record["password_exposed"] and record["hash_exposed"]
    assert record["untrusted_text"]["account"] == "c***@example.com"
    for secret in (PASSWORD, PASSWORD[:2] + "*", HASH, EMAIL, USERNAME, "5550100"):
        assert secret not in raw
    assert (len(out["observations"]), out["truncated"]) == (MAX_RECORDS, True)


async def test_no_tool_accepts_a_password():
    for tool in await server.mcp.list_tools():
        properties = tool.parameters.get("properties", {})
        assert not [p for p in properties if "pass" in p.lower()], tool.name


@pytest.mark.parametrize("email", ["bob@example.com", "bob404@example.com"])
@pytest.mark.parametrize("code", [401, 429, 503])
async def test_a_failed_email_lookup_is_never_a_clean_result(email, code):
    out = await _wire(HibpClient("k"), _status(code)).check_email(email)
    assert out["available"] is False
    assert f"HTTP {code}" in out["error"]
    assert "breach_count" not in out and "status" not in out


async def test_a_leakcheck_refusal_is_never_a_clean_result():
    client = _wire(LeakCheckClient("k"), _status(200, json={"success": False, "error": "x"}))
    out = await client.lookup(EMAIL)
    assert out["available"] is False and "found" not in out


@pytest.mark.parametrize("value", ["..", ".", "not-an-address"])
async def test_a_value_that_is_not_an_address_is_never_sent(value):
    client = _wire(HibpClient("k"), lambda request: pytest.fail("sent"))
    assert (await client.check_email(value))["available"] is False


async def test_a_real_404_is_no_known_match():
    out = await _wire(HibpClient("k"), _status(404)).check_email(EMAIL)
    assert (out["breach_count"], out["status"]) == (0, "no_known_match")


async def test_a_crafted_address_cannot_change_the_hibp_endpoint():
    seen = []

    def handler(request):
        seen.append(request.url.raw_path.decode())
        return httpx.Response(200, json=[])

    await _wire(HibpClient("k"), handler).check_email("../breaches?x=#@")
    assert seen == [
        "/api/v3/breachedaccount/..%2Fbreaches%3Fx%3D%23%40?truncateResponse=false"
    ]


@pytest.mark.parametrize("code", [200, 429])
async def test_lookups_are_not_logged(caplog, code):
    # httpx is left at the level the server module gave it.
    caplog.set_level(logging.INFO, logger="threatintel")
    body = [] if code == 200 else {}
    await _wire(HibpClient("k"), _status(code, json=body)).check_email(EMAIL)
    body = {"found": 0, "result": []}
    await _wire(LeakCheckClient("k"), _status(code, json=body)).lookup(EMAIL)
    # Positive control: both clients did log.
    assert "hibp" in caplog.text and "leakcheck" in caplog.text
    assert "canary" not in caplog.text


class _Tty:
    def isatty(self):
        return True


def test_password_command_refuses_arguments_and_pipes(monkeypatch, capsys):
    monkeypatch.setattr(password_check.getpass, "getpass", lambda *_: pytest.fail("prompted"))
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr(sys, "argv", ["check", PASSWORD])
    assert password_check.main() == 2
    assert PASSWORD not in "".join(capsys.readouterr())
    monkeypatch.setattr(sys, "argv", ["check"])
    monkeypatch.setattr(_Tty, "isatty", lambda self: False)
    assert password_check.main() == 2


@pytest.mark.parametrize("found,code,exit_code", [(True, 200, 1), (False, 200, 0), (True, 503, 2)])
def test_password_command_sends_only_the_prefix(monkeypatch, capsys, found, code, exit_code):
    import hashlib

    sha1 = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()
    seen = []

    def handler(request):
        seen.append(request)
        # A count of 0 is a padding row and must not read as exposed.
        return httpx.Response(code, text=f"{sha1[5:]}:{7 if found else 0}\r\n")

    monkeypatch.setattr(password_check, "HibpClient", lambda: _wire(HibpClient(), handler))
    monkeypatch.setattr(password_check.HibpClient, "failure_reason", HibpClient.failure_reason, raising=False)
    monkeypatch.setattr(password_check.getpass, "getpass", lambda *_: PASSWORD)
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr(sys, "argv", ["check"])
    assert password_check.main() == exit_code
    assert {r.url.path for r in seen} == {f"/range/{sha1[:5]}"}
    assert PASSWORD not in "".join(capsys.readouterr())


def _compose_service(name: str) -> str:
    text = (REPO_ROOT / "docker-compose.yml").read_text()
    match = re.search(rf"^  {name}:\n(.*?)(?=^\S|^  \S)", text, re.M | re.S)
    assert match, name
    return "\n".join(
        line for line in match[1].splitlines() if not line.lstrip().startswith("#")
    )


def test_compose_publishes_on_loopback_by_default():
    ports = re.findall(r'- "(.*:3707)"', _compose_service("mcp-threatintel"))
    assert ports == ["${MCP_BIND_ADDR:-127.0.0.1}:${FASTMCP_PORT:-3707}:3707"]


def test_poller_gets_only_the_variables_it_uses():
    service = _compose_service("threatintel-poller")
    assert "env_file" not in service
    names = re.findall(r"^\s+- ([A-Z][A-Z_]+)(?:=.*)?$", service, re.M)
    assert sorted(names) == ["ABUSECH_API_KEY", "DB_PATH", "OTX_API_KEY", "TZ"]
