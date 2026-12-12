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


# ---- sign-in: remember the address, land where you were going ----

AUTH = (ROOT / "web" / "src" / "hooks" / "useAuth.tsx").read_text()
REMEMBER = (WEB / "lib" / "rememberedEmail.ts").read_text()


def test_sign_in_loads_the_profile_before_the_page_moves_on():
    """After a link or code sign-in the page navigates at once. The token used to be set
    with loading already false and no user, so the account page's useRequireUser sent
    the person straight back to /login. loginWithToken now loads the profile first."""
    fn = AUTH[AUTH.index("const loginWithToken = useCallback"):AUTH.index("const register = ")]
    assert fn.index("setIsLoading(true)") < fn.index("setToken(accessToken)")
    assert "await api.get<Entity>('/auth/me'" in fn
    assert "setUser(me)" in fn and "return me" in fn
    for page in (LOGIN, LINK):
        assert "const me = await loginWithToken(" in page
        assert page.index("await loginWithToken(") < page.index("navigate(safeReturnTo(data.next)")


def test_browsers_can_offer_the_address():
    assert 'name="email" type="email" required autoComplete="username"' in LOGIN
    assert "<form onSubmit={sendLink}" in LOGIN


def test_last_address_is_remembered_only_after_sign_in_and_shown_masked():
    assert "localStorage.setItem(KEY" in REMEMBER
    for page in (LOGIN, LINK):
        assert "rememberEmail(me?.email)" in page
    # Nothing else writes it: only a successful sign-in does.
    assert LOGIN.count("rememberEmail(") == 1 and LINK.count("rememberEmail(") == 1
    assert "`Continue as ${maskEmail(remembered)}`" in LOGIN
    assert "Use another email" in LOGIN
    # Never in re-auth mode, which has its own account to sign in as.
    assert "const offerRemembered = !reauth && !!remembered && !useOther" in LOGIN


def test_deleting_the_account_forgets_the_address():
    delete = SETTINGS[SETTINGS.index("const deleteAccount = useMutation"):]
    delete = delete[:delete.index("onError")]
    assert "forgetEmail()" in delete
