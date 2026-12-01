import { useState } from 'react'

import { trackCta, trackPluginCommandCopyAt, type CtaPlacement } from '../../lib/analytics'
import { PLUGIN_LINES } from '../lib/adLanding'

/**
 * The two Claude Code plugin lines in one block, with one "Copy both lines" button.
 * Used on /claude-code and in the result page's offer under the answer. Every copy
 * counts as the `copy_plugin_cmd` CTA; `placement` tags where it sat on the page.
 *
 * In-app browsers (Reddit's) often refuse clipboard writes. Then the lines are selected
 * and the person is told to copy them by hand; the onCopy handler counts that copy, and
 * nothing is counted for a copy that didn't happen.
 */

async function writeClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

/** Select the lines so the person can copy them by hand. */
function selectNode(el: HTMLElement | null): void {
  try {
    if (!el) return
    const range = document.createRange()
    range.selectNodeContents(el)
    const sel = window.getSelection()
    sel?.removeAllRanges()
    sel?.addRange(range)
  } catch {
    // Nothing to do: the text is still visible
  }
}

export function PluginLines({ id, placement, onCopied, onSelectionCopy, side = false }: {
  /** the id of the lines' element (unique on the page), for the manual-copy fallback */
  id: string
  placement?: CtaPlacement
  /** after a counted button copy (the /claude-code page adds its ad pixel here) */
  onCopied?: () => void
  /** after any copy by hand from the block */
  onSelectionCopy?: () => void
  /** on computers (md and up), the button sits beside the lines instead of under them */
  side?: boolean
}) {
  const [done, setDone] = useState(false)
  const [manual, setManual] = useState(false)
  const copy = async () => {
    if (!(await writeClipboard(PLUGIN_LINES.join('\n')))) {
      selectNode(document.getElementById(id))
      setManual(true)
      return
    }
    setManual(false)
    trackCta('copy_plugin_cmd', placement)
    onCopied?.()
    setDone(true)
    window.setTimeout(() => setDone(false), 1800)
  }
  const selectionCopied = () => {
    trackPluginCommandCopyAt(placement)
    onSelectionCopy?.()
  }
  return (
    <div onCopy={selectionCopied} className={`p-2 bg-background border border-border rounded-[14px] ${side ? 'md:flex md:flex-wrap md:items-center md:gap-x-2.5' : ''}`}>
      <div id={id} className={`px-2.5 py-2 grid gap-1.5 ${side ? 'md:flex-1 md:min-w-0' : ''}`}>
        {PLUGIN_LINES.map((line) => (
          <code key={line} className="block font-mono text-[14.5px] text-text [overflow-wrap:anywhere]">{line}</code>
        ))}
      </div>
      <button
        type="button"
        onClick={copy}
        className={`mt-1 w-full text-[14.5px] font-semibold px-4 py-[10px] rounded-[10px] ${side ? 'md:mt-0 md:w-auto md:px-5 md:py-3 md:whitespace-nowrap' : ''} ${done ? 'bg-surface-hover text-success' : 'text-white bg-gradient-to-r from-primary to-primary-dark'}`}
      >
        {done ? 'Copied both lines' : 'Copy both lines'}
      </button>
      <span role="status" aria-live="polite" className="sr-only">{done ? 'Copied both lines' : ''}</span>
      {manual && (
        <p role="status" className={`px-2.5 pt-1.5 pb-1 text-[12.5px] text-text-muted ${side ? 'md:basis-full' : ''}`}>
          This browser blocked the copy button. The lines are selected: press and hold (or Cmd/Ctrl+C) to copy them.
        </p>
      )}
    </div>
  )
}
