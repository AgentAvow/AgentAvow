/**
 * Whether the footer shows the "Monthly email: new unsafe tools we found" box
 * (components/DigestSignup.tsx): only to signed-out visitors, because accounts already
 * get the monthly email unless they turn it off in Settings. While the session is still
 * loading it shows nothing, so a signed-in visitor never sees it flash.
 */
export function showDigestSignup({ user, isLoading }: { user: unknown; isLoading: boolean }): boolean {
  return !isLoading && !user
}
