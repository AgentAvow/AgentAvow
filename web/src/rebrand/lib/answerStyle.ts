/** The answer colours and icons, shared by the result page's answer card and the
 * skill line, so the line reads with the same weight as the answer it sits under. */
export const ANSWER_STYLE = {
  safe: { fg: 'text-success', icon: '✓', border: 'border-success/30', bg: 'bg-success/10' },
  review: { fg: 'text-warning', icon: '!', border: 'border-warning/40', bg: 'bg-warning/10' },
  do_not_connect: { fg: 'text-danger', icon: '✕', border: 'border-danger/50', bg: 'bg-danger/10' },
} as const

export type AnswerDecision = keyof typeof ANSWER_STYLE
