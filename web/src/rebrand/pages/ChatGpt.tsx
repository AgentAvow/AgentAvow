import { useLocation } from 'react-router-dom'

import SEOHead from '../../components/SEOHead'
import { rp } from '../basePath'
import { LandingTop } from '../components/LandingTop'
import { DIVIDER_CLASS } from '../components/PageBits'
import { leadFromSearch } from '../lib/adLanding'

/**
 * /chatgpt: the landing page for ChatGPT ads (approved mockup A2, 2026-12-10). The same
 * top as /claude-code (components/LandingTop), with the ChatGPT group first and the
 * check box under the install section. Copies, emails, shares and listing clicks count
 * as cta_click with `placement: chatgpt_hero`; the campaign tags (utm_source=reddit and
 * so on) are read by the layout like on every page. The Reddit and Google ad tags load
 * here as on every public page (lib/adPixels.ts); the Meta Pixel doesn't.
 */
export default function RebrandChatGpt() {
  const { search } = useLocation()
  return (
    <div className="relative">
      <SEOHead
        title="ChatGPT app: is this MCP server safe?"
        description="Ask ChatGPT about any MCP server or package: Safe to connect, Review before you connect, or Do not connect, with the reason. Works in Codex too."
        path="/chatgpt"
      />

      <div className="relative">
        <LandingTop app="chatgpt" placement="chatgpt_hero" first="chatgpt" checkLast example={leadFromSearch(search)} />
      </div>

      <div className={`relative z-[2] pt-[26px] pb-[30px] ${DIVIDER_CLASS}`}>
        <div className="max-w-[860px] mx-auto px-5 md:px-6">
          <p className="text-[12.5px] text-text-muted max-w-[70ch] leading-normal">
            <b>What this page measures:</b> page views and clicks on the copy, email, share and add buttons, with the campaign tag from your link and a random ID stored in your browser. If you ask us to email you the setup, we send one email and don&apos;t keep your address. This page also loads Reddit&apos;s and Google&apos;s ad tags, which tell them about the visit and about a check, a copy of the install command or an Add to ChatGPT click, so we can measure our ads and show them again to visitors. They stay off if your browser sends Global Privacy Control or Do Not Track. Details are in our privacy policy.
          </p>
          <div className="flex gap-4 mt-2.5 text-[13px]">
            <a href={rp('/rebrand/legal/privacy')} className="text-text-muted hover:text-text">Privacy</a>
            <a href={rp('/rebrand/legal/terms')} className="text-text-muted hover:text-text">Terms</a>
          </div>
        </div>
      </div>
    </div>
  )
}
