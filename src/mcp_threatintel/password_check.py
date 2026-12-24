"""Check a password against HIBP from your own terminal.

This is a command and not an MCP tool on purpose. Anything passed to a tool has
already been through the model, its provider and the conversation history, and a
full hash of a weak password is no safer there than the password. Here the
password goes from the keyboard to this process, and only the first five
characters of its SHA-1 hash go to HIBP.
"""

import asyncio
import getpass
import sys

import httpx

from mcp_threatintel.clients.hibp import HibpClient

USAGE = "usage: mcp-threatintel-check-password  (takes no arguments; prompts for the password)"


async def _check(password: str) -> int:
    client = HibpClient()
    try:
        return (await client.check_password(password))["count"]
    finally:
        await client.close()


def main() -> int:
    """Exit 0: not found. 1: exposed. 2: no answer."""
    # A password in argv lands in shell history and the process list, and a
    # piped one was usually typed into a command line first.
    if len(sys.argv) > 1 or not sys.stdin.isatty():
        print(USAGE, file=sys.stderr)
        print("Run it in an interactive terminal.", file=sys.stderr)
        return 2
    password = getpass.getpass("Password to check (not shown): ")
    if not password:
        print("No password entered.", file=sys.stderr)
        return 2
    try:
        count = asyncio.run(_check(password))
    except httpx.HTTPError as exc:
        reason = HibpClient.failure_reason(exc)
        print(f"HIBP could not be reached ({reason}). No answer.", file=sys.stderr)
        return 2
    if count:
        print(f"EXPOSED: seen {count:,} times in known breaches. Stop using it.")
        return 1
    print("Not found in HIBP's known breaches. That does not make it a strong password.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
