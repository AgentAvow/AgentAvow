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
 * each widget draws inside its own shadow root. The request
 * carries no credentials. Under a Content-Security-Policy, allow
 * script-src https://agentavow.com and connect-src https://agentavow.com.
 *
 * Attributes on each element:
 *   data-agentavow-answer  required: "owner/repo", "npm/chalk", "pypi/requests",
 *                          or an MCP server's https URL
 *   data-size              "pill" (default) | "card"
 *   data-theme             "dark" (default) | "light"
 *
 * Listings added later, or an element whose data-agentavow-answer changes (a
 * single-page app), are picked up on their own; dispatching `agentavow:render` on
 * document forces a pass.
 */
(function () {
  'use strict';

  var SCRIPT = document.currentScript;
  var ORIGIN = (function () {
    try { return new URL(SCRIPT.src).origin; } catch (e) { return 'https://agentavow.com'; }
  })();
  var ATTR = 'data-agentavow-answer';
  var SEL = '[' + ATTR + ']';
  var ENDPOINT = ORIGIN + '/api/v1/public/scan/lookup?';
  // One request carries at most MAX_IDS ids and stays under MAX_URL characters, so a
  // page of long MCP URLs never gets a 414.
  var MAX_IDS = 50;
  var MAX_URL = 6000;
  var MAX_ID_LEN = 512; // the lookup's own cap on one id
  var has = Object.prototype.hasOwnProperty;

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

  // A constructable stylesheet is not subject to a style-src CSP, so the widget draws
  // on hosts without 'unsafe-inline'. Older browsers get a <style> element instead.
  var SHEET = (function () {
    try {
      var s = new CSSStyleSheet();
      s.replaceSync(CSS);
      return s;
    } catch (e) { return null; }
  })();

  function h(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function idOf(n) { return (n.getAttribute(ATTR) || '').trim(); }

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
    if (SHEET && 'adoptedStyleSheets' in root) {
      root.adoptedStyleSheets = [SHEET];
    } else {
      root.appendChild(h('style', null, CSS));
    }

    var graded = res && res.status === 'graded' && typeof res.answer === 'string' &&
      has.call(PHRASE, res.answer);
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

  function param(id) { return 'id=' + encodeURIComponent(id); }

  // Split ids into requests by count and by URL length.
  function chunks(ids) {
    var out = [];
    var cur = [];
    var len = ENDPOINT.length;
    ids.forEach(function (id) {
      var add = param(id).length + 1;
      if (cur.length && (cur.length >= MAX_IDS || len + add > MAX_URL)) {
        out.push(cur);
        cur = [];
        len = ENDPOINT.length;
      }
      cur.push(id);
      len += add;
    });
    if (cur.length) out.push(cur);
    return out;
  }

  function lookup(ids) {
    return fetch(ENDPOINT + ids.map(param).join('&'), { credentials: 'omit', mode: 'cors' })
      .then(function (r) { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then(function (body) {
        var out = Object.create(null);
        (body && Array.isArray(body.results) ? body.results : []).forEach(function (x) {
          if (x && typeof x.id === 'string') out[x.id] = x;
        });
        return out;
      });
  }

  // The id each element was last drawn (or is being looked up) for. An element whose
  // id changes is drawn again; one already showing its id is left alone.
  var drawn = typeof WeakMap === 'function' ? new WeakMap() : null;

  // After a failed request, wait before asking again: 5 s, then 30 s, then 2 min (and
  // 2 min from then on). A success resets it.
  var BACKOFF = [5000, 30000, 120000];
  var failures = 0;
  var retryAt = 0;
  var retryTimer = null;

  function failed() {
    if (Date.now() < retryAt) return; // another request of the same pass already failed
    var wait = BACKOFF[Math.min(failures, BACKOFF.length - 1)];
    failures += 1;
    retryAt = Date.now() + wait;
    if (retryTimer) clearTimeout(retryTimer);
    retryTimer = setTimeout(function () { retryTimer = null; render(); }, wait);
  }

  // Empty an element's widget, so a lookup that fails never leaves another tool's
  // answer showing.
  function clear(n) {
    var root = n.shadowRoot;
    if (root) while (root.firstChild) root.removeChild(root.firstChild);
  }

  function render(scope) {
    var nodes = (scope || document).querySelectorAll(SEL);
    var waiting = Date.now() < retryAt;
    var pending = [];
    var ids = [];
    for (var i = 0; i < nodes.length; i++) {
      var n = nodes[i];
      var id = idOf(n);
      var was = drawn ? drawn.get(n) : undefined;
      if (!id) {
        // Emptied: drop the old answer.
        if (drawn && was !== undefined) drawn.delete(n);
        clear(n);
        continue;
      }
      if (drawn ? was === id : n.shadowRoot) continue;
      if (was !== undefined) clear(n);
      if (id.length > MAX_ID_LEN) {
        // The lookup refuses ids this long (and would refuse the whole batch with
        // them), so never send one.
        if (drawn) drawn.set(n, id);
        draw(n, null);
        continue;
      }
      if (waiting) {
        // Backing off: the scheduled retry draws it.
        if (drawn && was !== undefined) drawn.delete(n);
        continue;
      }
      if (drawn) drawn.set(n, id);
      pending.push(n);
      if (ids.indexOf(id) < 0) ids.push(id);
    }
    chunks(ids).forEach(function (chunk) {
      var mine = pending.filter(function (n) { return chunk.indexOf(idOf(n)) >= 0; });
      lookup(chunk).then(function (byId) {
        failures = 0;
        retryAt = 0;
        mine.forEach(function (n) {
          var id = idOf(n);
          // Skip an element whose id changed while this request was out; the newer
          // lookup draws it.
          if (drawn && drawn.get(n) !== id) return;
          if (chunk.indexOf(id) >= 0) draw(n, byId[id]);
        });
      }).catch(function () {
        // Leave the element empty (the listing still works) and retry after a wait.
        mine.forEach(function (n) { if (drawn && drawn.get(n) === idOf(n)) drawn.delete(n); });
        failed();
      });
    });
  }

  // Listings added later (a single-page app, infinite scroll) and changed ids are
  // picked up on their own; `agentavow:render` on document forces a pass.
  var timer = null;
  function soon() {
    if (timer) return;
    timer = setTimeout(function () { timer = null; render(); }, 60);
  }
  function start() {
    render();
    if (typeof MutationObserver === 'function') {
      new MutationObserver(soon).observe(document.documentElement, {
        childList: true, subtree: true, attributes: true, attributeFilter: [ATTR],
      });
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
