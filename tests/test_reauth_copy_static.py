"""Static checks for the re-auth step of Settings, Change email: say which account to
sign in as (masked) before leaving the page and on the sign-in page, and refuse another
address there. File-only: run with --noconftest."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web" / "src" / "rebrand"
SETTINGS = (WEB / "pages" / "Settings.tsx").read_text()
LOGIN = (WEB / "pages" / "Login.tsx").read_text()
LINK = (WEB / "pages" / "LoginLink.tsx").read_text()
REAUTH = (WEB / "lib" / "reauth.ts").read_text()


def test_copy_is_plain_and_names_the_masked_account():
    assert "To change your email, sign in again as ${masked} to confirm it's you." in REAUTH
    assert "That's not the account you were changing. Sign in as ${masked}." in REAUTH


def test_mask_matches_the_api():
    # mask_email in src/api/email_link_router.py: first letter, "•••@", the domain.
    assert "(local.slice(0, 1) || '•') + '•••@' + domain" in REAUTH


def test_only_the_masked_address_is_stored():
    assert "saveReauthHint(masked)" in SETTINGS
    assert "sessionStorage.setItem(KEY, masked)" in REAUTH


def test_settings_shows_a_notice_before_the_trip_to_sign_in():
    change = SETTINGS[SETTINGS.index("function ChangeEmail"):SETTINGS.index("function SettingsBody")]
    # No redirect straight from the 403: a notice with a button, no native dialog.
    assert "onError: (err) => { if (needsReauth(err)) setReauth(true) }" in change
    assert "reauthLine(masked)" in change and "reauthLoginHref(" in change
    assert "window.confirm" not in change and "alert(" not in change


def test_login_in_reauth_mode():
    assert "params.get('reauth') === '1'" in LOGIN
    assert "reauthLine(reauthAs)" in LOGIN
    # Prefilled with the current address while the session knows it.
    assert "const linkEmail = typedEmail ?? reauthEmail" in LOGIN
    # Another address is refused before anything is sent.
    assert "if (reauthEmail && !sameAddress(addr, reauthEmail))" in LOGIN
    assert "reauth: reauth || undefined" in LOGIN
    # The API's 409 (no account was created) reads the same, on both pages.
    assert "status === 409" in LOGIN and "notTheAccountLine(" in LOGIN
    assert "status === 409" in LINK and "notTheAccountLine(reauthHint())" in LINK
    # "The link creates your free account" isn't said in re-auth mode.
    assert "{!reauth && <p" in LOGIN


def test_reauth_href_keeps_the_return_path():
    assert "loginHref(returnTo)" in REAUTH and "'reauth=1'" in REAUTH
