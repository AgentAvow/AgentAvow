import { Link } from 'react-router-dom'
import { decisionPhrase } from '../../components/trust/gradeSystem'
import { rp } from '../basePath'
import { ANSWER_STYLE, type AnswerDecision } from '../lib/answerStyle'


/** A GitHub repo that is a collection of agent skills shows both answers: the WORSE of
 * the repo's own and its skills' leads (option A, owner decision 2026-12-04), and the
 * other one is this line, right under it, coloured by its own answer:
 * "✕ Its skill: Do not connect · trust score 30/100 →", or, when the skill leads,
 * "✓ The repository itself: Safe to connect · trust score 90/100". `to` (no /rebrand
 * prefix) links the line; `skillTo` adds a link to the skill page beside a repo line. */
export function SkillAnswerLine({ subject = 'skill', decision, trustScore, to, skillTo, compact = false, note }: {
  subject?: 'skill' | 'repository'
  decision: string
  trustScore?: number | null
  to?: string
  skillTo?: string
  compact?: boolean
  note?: string
}) {
  const st = ANSWER_STYLE[decision as AnswerDecision]
  if (!st) return null
  const p = decisionPhrase(decision)
  const label = subject === 'skill' ? 'Its skill' : 'The repository itself'
  const text = (
    <>
      <span aria-hidden="true">{st.icon}</span>
      <span>{label}: {p.phrase}{trustScore != null ? ` · trust score ${trustScore}/100` : ''}{to ? ' →' : ''}</span>
    </>
  )
  const z = compact ? 'relative z-10 ' : ''
  return (
    <div
      className={`${compact ? 'mt-2 px-2.5 py-1.5 text-[14px]' : 'mt-3 px-4 py-3 text-[16px]'} rounded-xl border ${st.border} ${st.bg} ${st.fg} font-semibold`}
      data-testid="skill-answer-line" data-decision={decision} data-subject={subject}
    >
      {to
        ? <Link to={rp(`/rebrand${to}`)} className={`${z}inline-flex items-center gap-2 flex-wrap hover:underline`}>{text}</Link>
        : <span className="inline-flex items-center gap-2 flex-wrap">{text}</span>}
      {skillTo && <Link to={rp(`/rebrand${skillTo}`)} className={`${z}ml-3 text-[14px] text-primary-light hover:text-primary`}>See its skills →</Link>}
      {note && <p className="mt-1 text-[14px] font-normal text-text-muted">{note}</p>}
    </div>
  )
}
