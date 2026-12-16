"""Static checks for the re-auth step of Settings, Change email: say which account to
sign in as (masked) before leaving the page and on the sign-in page, and refuse another
address there. File-only: run with --noconftest."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web" / "src" / "rebrand"
SETTINGS = (WEB / "pages" / "Settings.tsx").read_text()
LOGIN = (WEB / "pages" / "Login.tsx").read_text()
SIGNIN = (WEB / "components" / "SignInButtons.tsx").read_text()
LINK = (WEB / "pages" / "LoginLink.tsx").read_text()
REAUTH = (WEB / "lib" / "reauth.ts").read_text()


def test_copy_is_plain_and_names_the_masked_account():
    assert ("One more step: confirm it's you. Sign in with ${masked} and we'll send the "
            "change right after." in REAUTH)
    # Not worded as a failure: no "sign in again", and the button says what it does.
    assert "sign in again" not in REAUTH.lower()
    assert "Confirm it&apos;s me</button>" in SETTINGS and ">Sign in again<" not in SETTINGS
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


CONFIRM = (WEB / "pages" / "EmailChangeConfirm.tsx").read_text()


def test_an_email_change_remembers_the_new_address():
    submit = CONFIRM[CONFIRM.index("const submit = async"):CONFIRM.index("const title =")]
    # Both confirm and undo go through here; the address after the change wins.
    assert "const me = await loginWithToken(" in submit
    assert submit.index("loginWithToken(") < submit.index("rememberEmail(me?.email)")


def test_a_failed_sign_in_still_ends_loading_and_the_effect_waits():
    fn = AUTH[AUTH.index("const loginWithToken = useCallback"):AUTH.index("const register = ")]
    assert "finally {" in fn
    fin = fn[fn.index("finally {"):]
    assert "signingIn.current = false" in fin and "setIsLoading(false)" in fin
    assert fn.index("signingIn.current = true") < fn.index("setToken(accessToken)")
    effect = AUTH[AUTH.index("useEffect(() => {"):AUTH.index("const login = ")]
    assert "if (signingIn.current) return" in effect


def test_remembered_address_survives_sign_out_and_can_be_forgotten():
    # Sign-out leaves it; deactivate and delete clear it; the sign-in page can forget it.
    assert "forgetEmail" not in AUTH
    deactivate = SETTINGS[SETTINGS.index("const deactivate = useMutation"):]
    assert "forgetEmail()" in deactivate[:deactivate.index("onError")]
    assert "Forget this address" in LOGIN and "forgetEmail(); setRemembered('')" in LOGIN
    assert "It stays across sign-out on" in REMEMBER


def test_409_page_offers_a_normal_link():
    assert "Send me a normal sign-in link instead" in LINK
    assert "api.post('/auth/email-link/plain', { token })" in LINK


# ---- 12-11: the change was dropped after signing in again ----

CALLBACK = (ROOT / "web" / "src" / "pages" / "AuthCallback.tsx").read_text()
RETURN_TO = (WEB / "lib" / "returnTo.ts").read_text()


def test_settings_sends_the_change_again_after_signing_in_again():
    change = SETTINGS[SETTINGS.index("function ChangeEmail"):SETTINGS.index("function SettingsBody")]
    go = change[change.index("const goSignIn"):]
    assert "savePendingEmailChange(change.variables, accountId)" in go
    resume = change[change.index("const resumed = useRef(false)"):change.index("const goSignIn")]
    assert "takePendingEmailChange(accountId)" in resume
    assert "<ChangeEmail current={user.email} accountId={user.id} />" in SETTINGS and "change.mutate(to)" in resume
    # Once: read-and-remove, and a ref guard.
    pending = (WEB / "lib" / "pendingEmailChange.ts").read_text()
    assert "sessionStorage.removeItem(KEY)" in pending
    assert "if (resumed.current || !accountId) return" in resume


def _provider_button(provider: str) -> str:
    """The <GitHubSignInButton …/> or <GoogleSignInButton …/> element in Login.tsx."""
    tag = {"github": "<GitHubSignInButton", "google": "<GoogleSignInButton"}[provider]
    assert LOGIN.count(tag) == 1
    start = LOGIN.index(tag)
    return LOGIN[start:LOGIN.index("/>", start)]


def _component(name: str) -> str:
    """The body of an exported button component in SignInButtons.tsx."""
    start = SIGNIN.index(f"export function {name}(")
    return SIGNIN[start:SIGNIN.index("\n}\n", start)]


def test_google_and_github_sign_in_come_back_to_where_they_started():
    for provider in ("github", "google"):
        button = _provider_button(provider)
        assert f'href="/api/v1/auth/{provider}"' in button
        assert (f"onClick={{() => {{ saveOAuthReturn(returnTo); "
                f"savePendingSignInMethod('{provider}') }}}}") in button
    # The shared buttons pass both through to the link itself.
    for name in ("GitHubSignInButton", "GoogleSignInButton"):
        body = _component(name)
        assert "href={href}" in body and "onClick={onClick}" in body
    # Always taken (even when the server sent `next`), so a stale one never lingers.
    assert "const started = takeOAuthReturn()" in CALLBACK
    assert "safeReturnTo(params.get('next')) ?? started" in CALLBACK
    assert CALLBACK.index("takeOAuthReturn()") < CALLBACK.index("if (accessToken && refreshToken)")
    # Only a same-site path comes back out.
    assert "return safeReturnTo(raw)" in RETURN_TO


# ---- 12-15: the sign-in method used last on this device is marked ----


def test_last_method_is_remembered_only_after_a_sign_in_that_worked():
    assert "const METHOD_KEY = 'agentavow-last-sign-in-method'" in REMEMBER
    assert "localStorage.setItem(METHOD_KEY, method)" in REMEMBER
    # Email: link and code, only once the profile loaded.
    for page in (LOGIN, LINK):
        assert page.count("rememberSignInMethod(") == 1
        assert "if (me) rememberSignInMethod('email')" in page
    # GitHub/Google: the button clicked rides in sessionStorage to the callback, which
    # always takes it and stores it (and the address) only after loginWithToken worked.
    assert "sessionStorage.setItem(PENDING_METHOD_KEY, method)" in REMEMBER
    assert "sessionStorage.removeItem(PENDING_METHOD_KEY)" in REMEMBER
    taken = CALLBACK.index("takePendingSignInMethod()")
    assert taken < CALLBACK.index("if (accessToken && refreshToken)")
    ok = CALLBACK[CALLBACK.index(".then((me) => {"):]
    assert "if (me && method) {" in ok
    assert ok.index("rememberSignInMethod(method)") < ok.index("navigate(")
    # Only the method: "Continue as" (an email link) stays for email sign-ins only.
    assert "rememberEmail" not in CALLBACK
    # Never sent anywhere: no request carries it.
    assert "api." not in REMEMBER and "fetch(" not in REMEMBER


def test_callback_storage_calls_are_fail_safe():
    # A storage error (Safari private mode, storage off) never blocks or redirects the
    # sign-in: each new storage call in the callback sits in its own try/catch.
    assert "try { method = takePendingSignInMethod() } catch { method = '' }" in CALLBACK
    assert "try { rememberSignInMethod(method) } catch {" in CALLBACK
    for call in ("takePendingSignInMethod()", "rememberSignInMethod("):
        line = next(ln for ln in CALLBACK.splitlines() if call in ln and "import" not in ln)
        assert "try {" in line and "catch" in line
    # The helpers themselves also swallow storage errors.
    for fn in ("rememberSignInMethod", "takePendingSignInMethod"):
        body = REMEMBER[REMEMBER.index(f"export function {fn}"):]
        body = body[:body.index("\n}\n")]
        assert "try {" in body and "catch" in body


def test_last_used_tag_is_in_the_button_text():
    # Email: the tag sits inside the button's text, read as "…, last used".
    assert "<span className=\"sr-only\">, </span>Last used" in LOGIN
    assert LOGIN.count("lastMethod === 'email' && <LastUsed />") == 2
    # GitHub/Google: each button gets its own flag...
    for provider in ("github", "google"):
        assert f"lastUsed={{lastMethod === '{provider}'}}" in _provider_button(provider)
    # ...shown as a visible tag under the link (Google's artwork can't hold text) and
    # spoken as part of the link's accessible name.
    for name, label in (("GitHubSignInButton", "GitHub"), ("GoogleSignInButton", "Google")):
        body = _component(name)
        assert (f"aria-label={{lastUsed ? 'Sign in with {label}, last used' : "
                f"'Sign in with {label}'}}") in body
        assert "<LastUsedUnder show={lastUsed} />" in body
    under = SIGNIN[SIGNIN.index("function LastUsedUnder"):]
    under = under[:under.index("\n}\n")]
    assert "if (!show) return null" in under and "Last used" in under


def test_forgetting_clears_the_method_too():
    forget = REMEMBER[REMEMBER.index("export function forgetEmail"):]
    assert "localStorage.removeItem(KEY)" in forget
    assert "localStorage.removeItem(METHOD_KEY)" in forget
    assert "forgetEmail(); setRemembered(''); setLastMethod('')" in LOGIN
