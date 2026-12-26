// Text quoted from a checked tool (a finding's name, a file path, a reason that names one)
// as one line of plain text: no line breaks, control or invisible characters, no Markdown
// links, images or bold, and never longer than `limit`. Ordinary text comes back unchanged.
// The hosted connector applies the same rules. Used by the CLI and by the gates.

const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\u{115f}\u{1160}\u{3164}\u{ffa0}\u{2800}\u{34f}\u{fe00}-\u{fe0e}\u{e0100}-\u{e01ef}]/gu;
// <https://...>, <me@host>, comments and the HTML tags Markdown lets through; not <dir>.
const TAG = new RegExp(
  '(?<!<)<+(?=[a-z][a-z0-9+.-]{1,31}:|[\\w.+-]{1,64}@|/?[a-z][a-z0-9-]*\\s+[\\w:-]+\\s*='
  + '|/?(?:a|b|blockquote|br|em|h[1-6]|hr|i|img|li|ol|p|strong|table|td|th|tr|u|ul)\\s*/?>'
  + '|!--)', 'gi');
const FENCE = /(`|~)\1{2,}/g;
const STARS = /(?<![\p{L}\p{N}/*])\*{2,}(?=[^\s*/])([^*]+)(?<=[^\s*/])\*{2,}(?![\p{L}\p{N}/*])/gu;
const BARS = /(?<![\p{L}\p{N}_])__(?=[^\s_])([^\s_]*\s[^_]*)(?<=[^\s_])__(?![\p{L}\p{N}_])/gu;
// ##[error]x and ##vso[...]x: GitHub and Azure runners obey these anywhere in a printed line.
const CI_COMMAND = /##(?=(?:vso)?\[)/g;
const LINE_START =/^(?:(?:#{1,6}|>+|[-*+|]|\d{1,9}[.)])\s+)+/;

/**
 * @param {unknown} value
 * @param {number} [limit]
 * @returns {string}
 */
export function plain(value, limit = 400) {
  // Nothing past four times the limit can be shown, so the patterns never read it.
  let s = String(value ?? '').slice(0, 4 * limit + 200)
    .replace(/\s+/g, ' ').replace(HIDDEN, '').replace(/\s+/g, ' ').trim();
  // Taking one mark away can bring two parts of another together: go round until it settles.
  for (let i = 0, before = ''; i < 5 && s !== before; i++) {
    before = s;
    s = s.replace(TAG, '').replace(FENCE, '$1').replace(STARS, '$1').replace(BARS, '$1')
      .replace(/\]\(/g, '] (').replace(CI_COMMAND, '## ').replace(LINE_START, '');
  }
  return s.length <= limit ? s : `${s.slice(0, limit - 1).replace(HIDDEN, '').trimEnd()}…`;
}
