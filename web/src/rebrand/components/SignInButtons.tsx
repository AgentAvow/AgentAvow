/**
 * Third-party sign-in buttons, drawn the way their owners' brand rules ask.
 *
 * Google: the official "Sign in with Google" button image, Dark theme, rectangular,
 * unchanged (fill #131314, 1px #8E918F stroke, #E3E3E3 text, standard-colour "G",
 * Google's padding and font), from the pre-approved assets in Google's
 * signin-assets.zip (https://developers.google.com/identity/branding-guidelines).
 * The PNG is used rather than the SVG because the SVG needs the Google Sans font.
 * It is only ever scaled with its aspect ratio kept. No Google script is loaded.
 *
 * GitHub: the current Invertocat (Primer octicon mark-github-24), unmodified, in
 * plain white on the dark theme and plain black on the light one
 * (https://brand.github.com/foundations/logo).
 *
 * Both buttons are the same size, so Google's sits at least as prominently as
 * GitHub's. The "Last used" mark sits under the button (Google's artwork can't
 * carry extra text) and is read out as part of the button's name.
 */

/** Rendered size: Google's 180x40 artwork at 1.2x, aspect ratio kept. */
const BUTTON_W = 216
const BUTTON_H = 48

const GITHUB_MARK = 'M10.226 17.284c-2.965-.36-5.054-2.493-5.054-5.256 0-1.123.404-2.336 1.078-3.144-.292-.741-.247-2.314.09-2.965.898-.112 2.111.36 2.83 1.01.853-.269 1.752-.404 2.853-.404 1.1 0 1.999.135 2.807.382.696-.629 1.932-1.1 2.83-.988.315.606.36 2.179.067 2.942.72.854 1.101 2 1.101 3.167 0 2.763-2.089 4.852-5.098 5.234.763.494 1.28 1.572 1.28 2.807v2.336c0 .674.561 1.056 1.235.786 4.066-1.55 7.255-5.615 7.255-10.646C23.5 6.188 18.334 1 11.978 1 5.62 1 .5 6.188.5 12.545c0 4.986 3.167 9.12 7.435 10.669.606.225 1.19-.18 1.19-.786V20.63a2.9 2.9 0 0 1-1.078.224c-1.483 0-2.359-.808-2.987-2.313-.247-.607-.517-.966-1.034-1.033-.27-.023-.359-.135-.359-.27 0-.27.45-.471.898-.471.652 0 1.213.404 1.797 1.235.45.651.921.943 1.483.943.561 0 .92-.202 1.437-.719.382-.381.674-.718.944-.943'

type ButtonProps = {
  href: string
  onClick?: () => void
  lastUsed?: boolean
}

/** The visible "Last used" tag under a button; the button's own name says it to screen readers. */
function LastUsedUnder({ show }: { show?: boolean }) {
  if (!show) return null
  return (
    <span aria-hidden="true" className="mt-1.5 inline-block rounded-full border border-current px-2 py-0.5 text-[11px] font-medium leading-none text-text-muted">
      Last used
    </span>
  )
}

export function GitHubSignInButton({ href, onClick, lastUsed }: ButtonProps) {
  return (
    <div className="flex flex-col items-center">
      <a
        href={href}
        onClick={onClick}
        aria-label={lastUsed ? 'Sign in with GitHub, last used' : 'Sign in with GitHub'}
        style={{ width: BUTTON_W, height: BUTTON_H }}
        className="flex items-center justify-center gap-3 border border-border rounded-[5px] text-[16px] font-medium text-text hover:bg-surface transition-colors"
      >
        {/* Official mark, unmodified: pure white on dark, pure black on light. */}
        <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true" className="text-white [[data-theme=light]_&]:text-black">
          <path fill="currentColor" d={GITHUB_MARK} />
        </svg>
        Sign in with GitHub
      </a>
      <LastUsedUnder show={lastUsed} />
    </div>
  )
}

export function GoogleSignInButton({ href, onClick, lastUsed }: ButtonProps) {
  return (
    <div className="flex flex-col items-center">
      <a
        href={href}
        onClick={onClick}
        aria-label={lastUsed ? 'Sign in with Google, last used' : 'Sign in with Google'}
        className="block rounded-[5px]"
      >
        <img
          src="/brand/google-signin-dark.png"
          srcSet="/brand/google-signin-dark.png 1x, /brand/google-signin-dark@2x.png 2x, /brand/google-signin-dark@3x.png 3x"
          width={BUTTON_W}
          height={BUTTON_H}
          alt=""
          draggable={false}
          className="block"
        />
      </a>
      <LastUsedUnder show={lastUsed} />
    </div>
  )
}
