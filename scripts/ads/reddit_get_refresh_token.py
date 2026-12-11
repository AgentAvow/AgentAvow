#!/usr/bin/env python3
"""Legacy, optional: get a Reddit Ads API refresh token on your own machine.

You do not need this script. Connect Reddit Ads from the admin dashboard instead:
  1. In Reddit Ads -> Business -> Developer Portal, create an app whose Redirect URL is
     exactly https://agentavow.com/api/v1/admin/ad-spend/reddit/callback
     (Reddit's guide: https://ads-api.reddit.com/docs/v3/guides/quick-start/create-dev-app).
  2. On https://agentavow.com/admin-dashboard (Marketing -> Connect Reddit Ads), paste
     the app's App ID and Secret and select Connect.
  3. Select Allow on Reddit's page. The server stores everything encrypted and the
     6-hourly sync (src/jobs/reddit_ads_spend.py) starts using it.

This script is the older route, kept for an install that prefers env settings: it gets
a refresh token for REDDIT_ADS_CLIENT_ID, REDDIT_ADS_CLIENT_SECRET,
REDDIT_ADS_REFRESH_TOKEN and REDDIT_ADS_ACCOUNT_ID, which the sync uses only when no
dashboard connection exists. It walks Reddit's OAuth consent in your browser and needs
an app whose Redirect URL is http://localhost:8765/callback (or pass --redirect-uri and
use --paste).

Run it:
    python3 scripts/ads/reddit_get_refresh_token.py --client-id <App ID>
It asks for the secret (hidden), opens the consent page, catches Reddit's redirect on
localhost, and prints the refresh token and your ad account IDs in this terminal. It
writes nothing to disk and sends the token nowhere else. Put the four values in the
server's .env.secrets yourself; the scope is read-only (adsread). Then recreate the
backend so it reads them (``docker compose -f docker-compose.prod.yml up -d backend``,
or scripts/deploy-prod.sh; a plain restart does not re-read env_file), then restart
nginx.

Only the Python standard library is used. Reddit's flow, per
https://ads-api.reddit.com/docs/v3/guides/quick-start/authenticate: authorize at
https://www.reddit.com/api/v1/authorize (duration=permanent), then exchange the code at
https://www.reddit.com/api/v1/access_token with HTTP Basic app id / secret.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import http.server
import json
import secrets
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

AUTHORIZE_URL = "https://www.reddit.com/api/v1/authorize"
TOKEN_URL = "https://www.reddit.com/api/v1/access_token"
API = "https://ads-api.reddit.com/api/v3"
USER_AGENT = "script:agentavow-ad-spend-setup:v1"
DEFAULT_REDIRECT = "http://localhost:8765/callback"


def consent_url(client_id: str, redirect_uri: str, state: str) -> str:
    return AUTHORIZE_URL + "?" + urllib.parse.urlencode({
        "client_id": client_id, "response_type": "code", "state": state,
        "redirect_uri": redirect_uri, "duration": "permanent", "scope": "adsread",
    })


def code_from_redirect(url: str, state: str) -> str:
    """The ``code`` in Reddit's redirect, after checking ``state`` (CSRF)."""
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url.strip()).query)
    if q.get("error"):
        raise SystemExit(f"Reddit refused: {q['error'][0]}")
    if q.get("state", [""])[0] != state:
        raise SystemExit("The redirect's state did not match; start again.")
    code = q.get("code", [""])[0].removesuffix("#_")
    if not code:
        raise SystemExit("No code in the redirect URL.")
    return code


def wait_for_redirect(redirect_uri: str) -> str:
    """Serve one request on the redirect URI's localhost port; return its full URL."""
    parts = urllib.parse.urlsplit(redirect_uri)
    got: dict[str, str] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (http.server's name)
            if urllib.parse.urlsplit(self.path).path != (parts.path or "/"):
                self.send_response(404)
                self.end_headers()
                return
            got["url"] = f"{parts.scheme}://{parts.netloc}{self.path}"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Done. You can close this tab and go back to the terminal.")
            threading.Thread(target=self.server.shutdown, daemon=True).start()

        def log_message(self, *args):  # keep the code out of the terminal log
            pass

    server = http.server.HTTPServer(("127.0.0.1", parts.port or 80), Handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return got["url"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token POST carries the app secret: never follow a redirect with it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post_token(client_id: str, secret: str, form: dict) -> dict:
    basic = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    req = urllib.request.Request(
        TOKEN_URL, data=urllib.parse.urlencode(form).encode(), method="POST",
        headers={"Authorization": f"Basic {basic}", "User-Agent": USER_AGENT,
                 "Content-Type": "application/x-www-form-urlencoded"})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"Token exchange failed: HTTP {exc.code}") from None


def _get(path: str, access_token: str) -> dict:
    req = urllib.request.Request(API + path, headers={
        "Authorization": f"Bearer {access_token}", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (fixed https URL)
        return json.load(resp)


def list_ad_accounts(access_token: str) -> list[tuple[str, str]]:
    """(id, name) of every ad account in your businesses; empty if the call fails."""
    out: list[tuple[str, str]] = []
    try:
        for biz in _get("/me/businesses", access_token).get("data") or []:
            q = urllib.parse.quote(str(biz.get("id", "")), safe="")
            for acct in _get(f"/businesses/{q}/ad_accounts", access_token).get("data") or []:
                out.append((str(acct.get("id")), str(acct.get("name") or "")))
    except (urllib.error.URLError, ValueError):
        return []
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--client-id", required=True, help="the developer app's App ID")
    ap.add_argument("--redirect-uri", default=DEFAULT_REDIRECT,
                    help=f"must equal the app's Redirect URL (default {DEFAULT_REDIRECT})")
    ap.add_argument("--paste", action="store_true",
                    help="don't listen on localhost; paste the redirected URL instead")
    args = ap.parse_args(argv)

    secret = getpass.getpass("App secret (hidden): ").strip()
    if not secret:
        print("No secret given.", file=sys.stderr)
        return 2
    state = secrets.token_urlsafe(16)
    url = consent_url(args.client_id, args.redirect_uri, state)
    local = urllib.parse.urlsplit(args.redirect_uri).hostname in ("localhost", "127.0.0.1")

    print("\nOpening Reddit's consent page. Check the username shown is the account that")
    print("can see the ad account, then select Allow. If no browser opens, visit:\n")
    print(url + "\n")
    if args.paste or not local:
        webbrowser.open(url)
        redirected = input("Paste the full URL your browser landed on: ")
    else:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
        redirected = wait_for_redirect(args.redirect_uri)

    code = code_from_redirect(redirected, state)
    tokens = _post_token(args.client_id, secret, {
        "grant_type": "authorization_code", "code": code, "redirect_uri": args.redirect_uri})
    refresh = tokens.get("refresh_token")
    if not refresh:
        print("Reddit sent no refresh token (was duration=permanent refused?).",
              file=sys.stderr)
        return 1

    print("\nPut these in the server's .env.secrets (never in git):\n")
    print(f"REDDIT_ADS_CLIENT_ID={args.client_id}")
    print("REDDIT_ADS_CLIENT_SECRET=<the secret you typed>")
    print(f"REDDIT_ADS_REFRESH_TOKEN={refresh}")
    accounts = list_ad_accounts(tokens.get("access_token") or "")
    if len(accounts) == 1:
        print(f"REDDIT_ADS_ACCOUNT_ID={accounts[0][0]}")
    elif accounts:
        print("REDDIT_ADS_ACCOUNT_ID=<one of these>")
        for acct_id, name in accounts:
            print(f"    {acct_id}  {name}")
    else:
        print("REDDIT_ADS_ACCOUNT_ID=<from Reddit Ads Manager, the ad account's ID>")
    print("\nThen recreate the backend so it reads the new values (a plain restart does")
    print("not re-read env_file):")
    print("    docker compose -f docker-compose.prod.yml up -d backend")
    print("(or run scripts/deploy-prod.sh), then restart nginx. The next scheduler run")
    print("pulls the last 7 days.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
