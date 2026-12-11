"""The recorder step 2 runs (the upgrade checked on a restored copy of last night's database):
the same record and comparison as the upgrade scenario, as a command in its own image.

    recorder.py record URL --realms family,sustenaut,team > before.json
    recorder.py compare before.json after.json

record signs in to the Keycloak at URL (its base, as http://10.43.0.12:8080) with the client
credentials in KC_CLIENT_ID and KC_CLIENT_SECRET, a service account of the master realm (in step 2,
the throwaway one `kc.sh bootstrap-admin service` made on the copy), and prints
{"version": the server's Keycloak version, "realms": what state.record reads} as JSON.

compare prints what the first record holds that the second lacks or holds differently, privately:
paths and ids only, never a value, a username or an email, since the copy holds real people. It
exits 0 when nothing vanished or changed, 1 when something did, 2 when it can't read the records.
Neither ever prints a record.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from compare import vanished_or_changed


def client_credentials(url: str, client_id: str, secret: str):
    """httpx auth: a token by client credentials, fetched again whenever the server refuses one
    (the master realm's tokens last a minute; a large realm takes longer to read)."""
    import httpx

    class Auth(httpx.Auth):
        token = None

        def fetch(self) -> str:
            answer = httpx.post(f"{url}/realms/master/protocol/openid-connect/token", timeout=30, data={
                "grant_type": "client_credentials", "client_id": client_id, "client_secret": secret})
            answer.raise_for_status()
            return answer.json()["access_token"]

        def auth_flow(self, request):
            self.token = self.token or self.fetch()
            request.headers["Authorization"] = f"Bearer {self.token}"
            response = yield request
            if response.status_code == 401:
                self.token = self.fetch()
                request.headers["Authorization"] = f"Bearer {self.token}"
                yield request

    return Auth()


def record(url: str, realms: list[str]) -> dict:
    import httpx

    import state

    client_id, secret = os.environ.get("KC_CLIENT_ID"), os.environ.get("KC_CLIENT_SECRET")
    if not client_id or not secret:
        raise SystemExit("recorder: KC_CLIENT_ID and KC_CLIENT_SECRET name the master realm's admin service account")
    auth = client_credentials(url, client_id, secret)
    info = httpx.get(f"{url}/admin/serverinfo", auth=auth, timeout=60)
    info.raise_for_status()
    return {"version": info.json()["systemInfo"]["version"], "realms": state.record(url, auth, realms)}


def compare(before_path: str, after_path: str, out=sys.stdout) -> int:
    try:
        before = json.loads(Path(before_path).read_text())["realms"]
        after = json.loads(Path(after_path).read_text())["realms"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"recorder: can't read the records: {type(error).__name__}", file=sys.stderr)
        return 2
    lines = vanished_or_changed(before, after, private=True)
    for line in lines:
        print(line, file=out)
    print(f"{len(lines)} vanished or changed" if lines else "nothing vanished or changed", file=out)
    return 1 if lines else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="recorder.py", description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    rec = commands.add_parser("record", help="print what the Keycloak at URL holds, as JSON")
    rec.add_argument("url")
    rec.add_argument("--realms", required=True, help="comma-separated, as family,sustenaut,team")
    cmp = commands.add_parser("compare", help="what vanished or changed between two records")
    cmp.add_argument("before")
    cmp.add_argument("after")
    args = parser.parse_args(argv)
    if args.command == "record":
        json.dump(record(args.url.rstrip("/"), [r for r in args.realms.split(",") if r]), sys.stdout)
        print()
        return 0
    return compare(args.before, args.after)


if __name__ == "__main__":
    sys.exit(main())
