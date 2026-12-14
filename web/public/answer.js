/*!
 * AgentAvow answer widget, for stores and directories.
 *
 *   <script async src="https://agentavow.com/answer.js"></script>
 *   <span data-agentavow-answer="npm/chalk"></span>
 *
 * Shows AgentAvow's answer for a tool (Safe to connect, Review before you connect, or
 * Do not connect), its trust score and its adoption score, as a link to the full
 * report. Put one element per listing; the script looks them all up in one request
 * (the cache-only bulk lookup, /api/v1/public/scan/lookup), so a page of 50 listings
 * costs one call. It never starts a scan.
 *
 * It sets no cookies, uses no storage, adds no globals and no styles to your page:
 * each widget draws inside its own shadow root. The request carries no credentials.
 *
 * Attributes on each element:
 *   data-agentavow-answer  required: "owner/repo", "npm/chalk", "pypi/requests",
 *                          or an MCP server's https URL
 *   data-size              "pill" (default) | "card"
 *   data-theme             "dark" (default) | "light"
 *
 * Listings added later (a single-page app) are picked up on their own; dispatching
 * `agentavow:render` on document forces a pass.
 */
(function () {
  'use strict';

  var SCRIPT = document.currentScript;
  var ORIGIN = (function () {
    try { return new URL(SCRIPT.src).origin; } catch (e) { return 'https://agentavow.com'; }
  })();
  var MAX_IDS = 50;
  var SEL = '[data-agentavow-answer]';

  var PHRASE = {
    safe: { text: 'Safe to connect', dark: '#22C55E', light: '#15803D' },
    review: { text: 'Review before you connect', dark: '#F59E0B', light: '#B45309' },
    do_not_connect: { text: 'Do not connect', dark: '#EF4444', light: '#B91C1C' },
  };
  var THEME = {
    dark: { bg: '#0A0F0F', border: '#2A4040', text: '#E6EDF3', muted: '#9399B2', teal: '#2DD4BF', track: '#1C2B2B' },
    light: { bg: '#FFFFFF', border: '#D5E0E0', text: '#0F172A', muted: '#5B6478', teal: '#0F766E', track: '#E6EEEE' },
  };

  var CSS =
    ':host{all:initial;display:inline-block;vertical-align:middle;max-width:100%}' +
    'a{all:unset;cursor:pointer;box-sizing:border-box;display:inline-flex;align-items:center;gap:8px;' +
    "font:500 12.5px/1.2 'Geist',ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif;" +
    'border-radius:16px;padding:5px 11px 5px 9px;white-space:nowrap;flex-wrap:wrap;row-gap:3px;max-width:100%;border:1px solid var(--b);' +
    'background:var(--bg);color:var(--t);-webkit-font-smoothing:antialiased}' +
    'a:focus-visible{outline:2px solid var(--teal);outline-offset:2px}' +
    'a:hover{border-color:var(--teal)}' +
    '.dot{width:8px;height:8px;border-radius:50%;background:var(--c);flex:none;box-shadow:0 0 0 3px color-mix(in srgb,var(--c) 22%,transparent)}' +
    '.ph{color:var(--c);font-weight:650}' +
    '.sc{color:var(--m);font-variant-numeric:tabular-nums}.sc b{color:var(--t);font-weight:600}' +
    '.by{color:var(--teal);font-weight:600;letter-spacing:.01em}' +
    '.sep{color:var(--b)}' +
    '.grp{display:inline-flex;align-items:center;gap:8px;white-space:nowrap}' +
    /* card */
    'a.card{display:flex;flex-direction:column;align-items:stretch;gap:10px;border-radius:14px;' +
    'padding:14px 16px;width:280px;white-space:normal}' +
    '.card .top{display:flex;align-items:center;gap:9px}' +
    '.card .ph{font-size:16px;font-weight:700;letter-spacing:-.01em}' +
    '.card .dot{width:10px;height:10px}' +
    '.row{display:grid;grid-template-columns:72px 1fr 26px;align-items:center;gap:8px;font-size:12px;color:var(--m)}' +
    '.row b{color:var(--t);font-weight:600;text-align:right;font-variant-numeric:tabular-nums}' +
    '.bar{height:5px;border-radius:3px;background:var(--tr);overflow:hidden}' +
    '.bar i{display:block;height:100%;border-radius:3px}' +
    '.foot{display:flex;justify-content:space-between;font-size:11.5px;color:var(--m)}' +
    '.reason{font-size:12px;color:var(--m);line-height:1.4}';

  function h(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function scoreText(v) { return typeof v === 'number' ? String(v) : '–'; }

  function bar(label, value, color) {
    var row = h('div', 'row');
    row.appendChild(h('span', null, label));
    var track = h('span', 'bar');
    var fill = h('i');
    fill.style.width = (typeof value === 'number' ? Math.max(0, Math.min(100, value)) : 0) + '%';
    fill.style.background = color;
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(h('b', null, scoreText(value)));
    return row;
  }

  function draw(host, res) {
    var theme = THEME[host.getAttribute('data-theme') === 'light' ? 'light' : 'dark'];
    var isLight = theme === THEME.light;
    var card = host.getAttribute('data-size') === 'card';
    var root = host.shadowRoot || host.attachShadow({ mode: 'open' });
    while (root.firstChild) root.removeChild(root.firstChild);
    var style = h('style', null, CSS);
    root.appendChild(style);

    var graded = res && res.status === 'graded' && PHRASE[res.answer];
    var p = graded ? PHRASE[res.answer] : null;
    var color = p ? (isLight ? p.light : p.dark) : theme.muted;
    var a = h('a', card ? 'card' : null);
    a.href = (res && res.report_url) || ORIGIN;
    a.target = '_blank';
    a.rel = 'noopener';
    a.style.cssText = '--bg:' + theme.bg + ';--b:' + theme.border + ';--t:' + theme.text +
      ';--m:' + theme.muted + ';--teal:' + theme.teal + ';--tr:' + theme.track + ';--c:' + color;

    var phrase = p ? p.text + (res.certified ? ' · Certified' : '') : 'Not checked yet';
    a.setAttribute('aria-label', 'AgentAvow: ' + phrase +
      (graded ? ', trust score ' + scoreText(res.trust_score) + ' of 100, adoption score ' +
        scoreText(res.adoption_score) + ' of 100' : '') + '. Open the report.');

    if (card) {
      var top = h('div', 'top');
      top.appendChild(h('span', 'dot'));
      top.appendChild(h('span', 'ph', phrase));
      a.appendChild(top);
      if (graded) {
        a.appendChild(bar('Trust', res.trust_score, color));
        a.appendChild(bar('Adoption', res.adoption_score, theme.teal));
      } else {
        a.appendChild(h('div', 'reason', 'AgentAvow has not checked this tool. Open it to run a check.'));
      }
      var foot = h('div', 'foot');
      foot.appendChild(h('span', null, 'Same answer for everyone'));
      foot.appendChild(h('span', 'by', 'AgentAvow →'));
      a.appendChild(foot);
    } else {
      // Two groups that each stay on one line: on a narrow screen the scores and the
      // name wrap under the phrase together.
      var head = h('span', 'grp');
      head.appendChild(h('span', 'dot'));
      head.appendChild(h('span', 'ph', phrase));
      a.appendChild(head);
      var tail = h('span', 'grp');
      if (graded) {
        var sc = h('span', 'sc');
        sc.appendChild(document.createTextNode('Trust '));
        sc.appendChild(h('b', null, scoreText(res.trust_score)));
        sc.appendChild(document.createTextNode(' · Adoption '));
        sc.appendChild(h('b', null, scoreText(res.adoption_score)));
        tail.appendChild(sc);
      }
      tail.appendChild(h('span', 'sep', '|'));
      tail.appendChild(h('span', 'by', 'AgentAvow'));
      a.appendChild(tail);
    }
    root.appendChild(a);
  }

  function lookup(ids) {
    var qs = ids.map(function (id) { return 'id=' + encodeURIComponent(id); }).join('&');
    return fetch(ORIGIN + '/api/v1/public/scan/lookup?' + qs, { credentials: 'omit', mode: 'cors' })
      .then(function (r) { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then(function (body) {
        var out = {};
        (body.results || []).forEach(function (x) { out[x.id] = x; });
        return out;
      });
  }

  // Elements already looked up (or being looked up), so a re-render never asks twice.
  var seen = typeof WeakSet === 'function' ? new WeakSet() : null;

  function render(scope) {
    var nodes = (scope || document).querySelectorAll(SEL);
    var pending = [];
    var ids = [];
    for (var i = 0; i < nodes.length; i++) {
      var n = nodes[i];
      var id = (n.getAttribute('data-agentavow-answer') || '').trim();
      if (!id || n.shadowRoot || (seen && seen.has(n))) continue;
      if (seen) seen.add(n);
      pending.push(n);
      if (ids.indexOf(id) < 0) ids.push(id);
    }
    for (var s = 0; s < ids.length; s += MAX_IDS) {
      (function (chunk) {
        lookup(chunk).then(function (byId) {
          pending.forEach(function (n) {
            var id = (n.getAttribute('data-agentavow-answer') || '').trim();
            if (chunk.indexOf(id) >= 0) draw(n, byId[id]);
          });
        }).catch(function () {
          // Leave the element empty (the listing still works); a later render retries.
          pending.forEach(function (n) { if (seen) seen.delete(n); });
        });
      })(ids.slice(s, s + MAX_IDS));
    }
  }

  // Listings added later (a single-page app, infinite scroll) are picked up on their
  // own; `agentavow:render` on document forces a pass.
  var timer = null;
  function soon() {
    if (timer) return;
    timer = setTimeout(function () { timer = null; render(); }, 60);
  }
  function start() {
    render();
    if (typeof MutationObserver === 'function') {
      new MutationObserver(soon).observe(document.documentElement, { childList: true, subtree: true });
    }
  }

  document.addEventListener('agentavow:render', function (e) {
    render(e && e.detail && e.detail.root);
  });
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
