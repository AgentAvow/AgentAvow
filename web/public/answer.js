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
 * each widget draws inside its own shadow root, in your page's font. The request
 * carries no credentials. Under a Content-Security-Policy, allow
 * script-src https://agentavow.com and connect-src https://agentavow.com.
 *
 * The marks are the site's own (web/src/rebrand/components/TrustMark.tsx): the trust
 * score as a segmented bar in its tier colour, adoption as the teal-to-magenta needle
 * gauge (never a safety colour), and Certified as the rosette with the score inside,
 * shown in place of the trust bar and only beside Safe to connect.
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
  var NS = 'http://www.w3.org/2000/svg';

  // The three answers (web/src/components/trust/gradeSystem.ts DECISIONS): vivid on
  // dark grounds, darkened on light.
  var PHRASE = {
    safe: { text: 'Safe to connect', dark: '#22C55E', light: '#15803D' },
    review: { text: 'Review before you connect', dark: '#F59E0B', light: '#B45309' },
    do_not_connect: { text: 'Do not connect', dark: '#EF4444', light: '#B91C1C' },
  };
  // Trust tiers (gradeSystem.ts TRUST_TIERS): floor, word, bar colour, text on light.
  var TIERS = [
    [96, 'Verified', '#16A34A', '#166534'],
    [81, 'Trusted', '#22C55E', '#15803D'],
    [51, 'Standard', '#5BBF3A', '#3F7D1F'],
    [31, 'Minimal', '#F59E0B', '#B45309'],
    [11, 'Restricted', '#F97316', '#C2410C'],
    [0, 'Blocked', '#EF4444', '#B91C1C'],
  ];
  // The site's dark and light palettes (web/src/index.css).
  var THEME = {
    dark: { bg: '#0A0F0F', surface: '#111B1B', border: '#2A4040', text: '#cdd6f4', muted: '#9399b2',
      teal: '#2DD4BF', magenta: '#E879F9' },
    light: { bg: '#F3F5F7', surface: '#FFFFFF', border: '#E2E8F0', text: '#1E293B', muted: '#64748B',
      teal: '#0F766E', magenta: '#A21CAF' },
  };
  var BRAND_FROM = '#2DD4BF';
  var BRAND_TO = '#E879F9';

  var CSS =
    // all:initial keeps the page's styles out; the font family is the host page's own.
    ':host{all:initial;font-family:inherit;display:inline-block;vertical-align:middle;max-width:100%}' +
    'a{all:unset;cursor:pointer;box-sizing:border-box;display:inline-flex;align-items:center;gap:10px;' +
    'font-size:12.5px;font-weight:500;line-height:1.2;' +
    'border-radius:16px;padding:5px 12px 5px 10px;white-space:nowrap;flex-wrap:wrap;row-gap:4px;max-width:100%;' +
    'border:1px solid var(--b);background:var(--bg);color:var(--t);-webkit-font-smoothing:antialiased}' +
    'a:focus-visible{outline:2px solid var(--teal);outline-offset:2px}' +
    'a:hover{border-color:var(--teal)}' +
    '.dot{width:8px;height:8px;border-radius:50%;background:var(--c);flex:none}' +
    '.ph{color:var(--c);font-weight:600}' +
    '.grp{display:inline-flex;align-items:center;gap:10px;white-space:nowrap}' +
    '.tail{flex-wrap:wrap;row-gap:4px}' +
    '.mk{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}' +
    '.lbl{font-size:10px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--m)}' +
    '.seg{display:inline-flex;gap:2px;align-items:flex-end}.seg i{display:block;width:5px;height:10px;border-radius:1px}' +
    '.num{font-size:14px;font-weight:800;line-height:1;font-variant-numeric:tabular-nums}' +
    '.grad{background:linear-gradient(100deg,var(--teal),var(--mag));-webkit-background-clip:text;background-clip:text;color:transparent}' +
    '.new{color:var(--m);font-weight:600}' +
    '.by{color:var(--teal);font-weight:600}' +
    '.sep{color:var(--b)}' +
    'svg{display:block;overflow:visible;flex:none}' +
    /* card */
    'a.card{display:flex;flex-direction:column;align-items:stretch;gap:14px;border-radius:16px;' +
    'padding:16px 18px;width:340px;max-width:100%;white-space:normal;background:var(--sf)}' +
    '.card .top{display:flex;align-items:center;gap:9px}' +
    '.card .ph{font-size:16px;font-weight:800}' +
    '.card .reason{font-size:12px;color:var(--m);line-height:1.4;margin-top:-8px}' +
    '.pair{display:flex;align-items:flex-start;border-radius:12px;background:var(--bg);padding:12px 0}' +
    '.cell{flex:1 1 0;display:flex;align-items:center;gap:10px;padding:0 12px;min-width:0}' +
    '.cell+.cell{border-left:1px solid var(--b)}' +
    '.vseg{display:flex;flex-direction:column-reverse;gap:2px}.vseg i{display:block;width:12px;height:4.5px;border-radius:1px}' +
    '.big{font-size:26px;font-weight:800;line-height:1;font-variant-numeric:tabular-nums}' +
    '.big small{font-size:10px;font-weight:500;color:var(--m);margin-left:2px;font-family:ui-monospace,Menlo,monospace}' +
    '.word{font-size:11px;font-weight:700;margin-top:4px;white-space:nowrap}' +
    '.kick{font-size:9.5px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--m);margin-bottom:5px;font-family:ui-monospace,Menlo,monospace}' +
    '.foot{display:flex;justify-content:space-between;font-size:11.5px;color:var(--m)}' +
    '.empty{font-size:12px;color:var(--m);line-height:1.4}';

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

  function s(tag, attrs, kids) {
    var n = document.createElementNS(NS, tag);
    for (var k in attrs) if (has.call(attrs, k)) n.setAttribute(k, attrs[k]);
    (kids || []).forEach(function (c) { n.appendChild(c); });
    return n;
  }

  function gradient(id, x1, y1, x2, y2, from, to) {
    return s('defs', {}, [s('linearGradient', { id: id, gradientUnits: 'userSpaceOnUse', x1: x1, y1: y1, x2: x2, y2: y2 }, [
      s('stop', { 'stop-color': from }), s('stop', { offset: '1', 'stop-color': to }),
    ])]);
  }

  function idOf(n) { return (n.getAttribute(ATTR) || '').trim(); }

  function num(v) { return typeof v === 'number' && isFinite(v) ? Math.max(0, Math.min(100, Math.round(v))) : null; }

  function tierOf(score) {
    for (var i = 0; i < TIERS.length; i++) if (score >= TIERS[i][0]) return TIERS[i];
    return TIERS[TIERS.length - 1];
  }

  // The site's adoption levels (TrustMark.tsx adoptionTierWord).
  function adoptionWord(pct) {
    return pct >= 88 ? 'Load-bearing' : pct >= 65 ? 'Widely relied' : pct >= 40 ? 'Established' : pct >= 15 ? 'Rising' : 'New';
  }

  // ── marks ──────────────────────────────────────────────────────────────────

  function polar(cx, cy, r, deg) {
    var a = (deg * Math.PI) / 180;
    return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
  }
  function arc(cx, cy, r, a0, a1) {
    var p0 = polar(cx, cy, r, a0), p1 = polar(cx, cy, r, a1);
    return 'M' + p0[0].toFixed(1) + ' ' + p0[1].toFixed(1) + ' A' + r + ' ' + r + ' 0 ' +
      (a1 - a0 > 180 ? 1 : 0) + ' 1 ' + p1[0].toFixed(1) + ' ' + p1[1].toFixed(1);
  }

  /** Adoption: the AdoptionMini half-gauge, teal-to-magenta fill and a teal needle. */
  function gauge(pct, width, theme, uid) {
    var cx = 50, cy = 46, r = 36, a0 = 180, a1 = 360;
    var on = pct != null && pct > 0;
    var ang = a0 + ((on ? pct : 0) / 100) * 180;
    var gid = 'g' + uid;
    var kids = [gradient(gid, 14, 0, 86, 0, BRAND_FROM, BRAND_TO)];
    if (on && ang > a0 + 2) kids.push(s('path', { d: arc(cx, cy, r, a0, ang), fill: 'none', stroke: 'url(#' + gid + ')', 'stroke-width': 7 }));
    kids.push(s('path', { d: arc(cx, cy, r, Math.max(ang, a0 + 0.5), a1), fill: 'none', stroke: theme.muted, 'stroke-width': 7, opacity: 0.25 }));
    if (on) {
      var p = polar(cx, cy, r - 8, ang);
      kids.push(s('line', { x1: cx, y1: cy, x2: p[0].toFixed(1), y2: p[1].toFixed(1), stroke: theme.teal, 'stroke-width': 3, 'stroke-linecap': 'round' }));
      kids.push(s('circle', { cx: cx, cy: cy, r: 4.2, fill: theme.teal }));
    } else {
      kids.push(s('circle', { cx: cx, cy: cy, r: 4.2, fill: theme.muted, opacity: 0.4 }));
    }
    return s('svg', { width: width, height: Math.round(width * 0.52), viewBox: '0 0 100 52', 'aria-hidden': 'true' }, kids);
  }

  // The Certified rosette outline (TrustMark.tsx rosettePath(60, 54, 50, 45, 22)).
  var ROSETTE = (function (cx, cy, R, r, n) {
    var step = (Math.PI * 2) / n, d = '';
    for (var i = 0; i < n; i++) {
      var a0 = i * step - Math.PI / 2, a1 = a0 + step, am = a0 + step / 2;
      var x0 = cx + r * Math.cos(a0), y0 = cy + r * Math.sin(a0);
      var x1 = cx + r * Math.cos(a1), y1 = cy + r * Math.sin(a1);
      var xm = cx + R * 1.08 * Math.cos(am), ym = cy + R * 1.08 * Math.sin(am);
      d += (i ? '' : 'M' + x0.toFixed(1) + ' ' + y0.toFixed(1)) +
        'Q' + xm.toFixed(1) + ' ' + ym.toFixed(1) + ' ' + x1.toFixed(1) + ' ' + y1.toFixed(1);
    }
    return d + 'Z';
  })(60, 54, 50, 45, 22);

  /** Certified: the rosette with the trust score inside. `ribbon` adds the TRUST caption
   * and CERTIFIED ribbon (the site's md badge); without it, the list-size badge. */
  function rosette(score, size, ribbon, theme, uid) {
    var gid = 'c' + uid;
    var fill = 'url(#' + gid + ')';
    var long = String(score).length > 2;
    var kids = [
      gradient(gid, 10, 4, 110, 104, BRAND_FROM, BRAND_TO),
      s('path', { d: ROSETTE, fill: fill }),
      s('circle', { cx: 60, cy: 54, r: 38, fill: theme.surface }),
      s('circle', { cx: 60, cy: 54, r: 33.5, fill: 'none', stroke: fill, 'stroke-width': 1.3, opacity: 0.55 }),
    ];
    var t;
    if (ribbon) {
      t = s('text', { x: 60, y: 37, 'text-anchor': 'middle', 'font-family': 'ui-monospace,Menlo,monospace', 'font-size': 7.5, 'font-weight': 700, 'letter-spacing': 1.6, fill: theme.muted });
      t.textContent = 'TRUST';
      kids.push(t);
      t = s('text', { x: 60, y: 70, 'text-anchor': 'middle', 'font-size': long ? 25 : 34, 'font-weight': 900, fill: fill });
      t.textContent = String(score);
      kids.push(t);
      kids.push(s('path', { d: 'M2 96H118L111 107L118 118H2L9 107Z', fill: fill }));
      t = s('text', { x: 60, y: 111, 'text-anchor': 'middle', 'font-family': 'ui-monospace,Menlo,monospace', 'font-size': 10.5, 'font-weight': 800, 'letter-spacing': 2.4, fill: '#06231f' });
      t.textContent = 'CERTIFIED';
      kids.push(t);
      return s('svg', { width: size, height: Math.round(size * 128 / 120), viewBox: '0 0 120 128', 'aria-hidden': 'true' }, kids);
    }
    t = s('text', { x: 60, y: 69, 'text-anchor': 'middle', 'font-size': long ? 32 : 44, 'font-weight': 900, fill: fill });
    t.textContent = String(score);
    kids.push(t);
    return s('svg', { width: size, height: size, viewBox: '4 0 112 110', 'aria-hidden': 'true' }, kids);
  }

  /** Trust at list scale (TrustMini): six segments and the score, in the tier colour. */
  function trustMini(score, theme, light) {
    var t = tierOf(score);
    var wrap = h('span', 'mk');
    wrap.appendChild(h('span', 'lbl', 'Trust'));
    var seg = h('span', 'seg');
    var lv = Math.round((score / 100) * 6);
    for (var i = 0; i < 6; i++) {
      var b = h('i');
      b.style.background = i < lv ? t[2] : theme.border;
      seg.appendChild(b);
    }
    wrap.appendChild(seg);
    var n = h('span', 'num', String(score));
    n.style.color = light ? t[3] : t[2];
    wrap.appendChild(n);
    return wrap;
  }

  /** Adoption at list scale (AdoptionMini): the gauge and the score in the brand gradient. */
  function adoptionMini(pct, theme, uid) {
    var wrap = h('span', 'mk');
    wrap.appendChild(h('span', 'lbl', 'Adoption'));
    wrap.appendChild(gauge(pct, 30, theme, uid));
    wrap.appendChild(pct != null && pct > 0 ? h('span', 'num grad', String(pct)) : h('span', 'num new', 'New'));
    return wrap;
  }

  /** The card's trust cell: the vertical 10-segment bar (TrustBar), the score /100 and
   * the tier word, or the Certified rosette in the bar's place. */
  function trustCell(score, certified, theme, light, uid) {
    var t = tierOf(score);
    var c = light ? t[3] : t[2];
    var cell = h('div', 'cell');
    if (certified) {
      cell.appendChild(rosette(score, 44, true, theme, uid));
    } else {
      var bar = h('span', 'vseg');
      var lv = Math.round(score / 10);
      for (var i = 0; i < 10; i++) {
        var b = h('i');
        b.style.background = i < lv ? t[2] : theme.border;
        bar.appendChild(b);
      }
      cell.appendChild(bar);
    }
    var txt = h('div');
    txt.appendChild(h('div', 'kick', 'Trust'));
    var big = h('div', 'big', String(score));
    big.style.color = certified ? '' : c;
    if (certified) big.className = 'big grad';
    big.appendChild(h('small', null, '/100'));
    txt.appendChild(big);
    var word = h('div', 'word', certified ? 'Certified' : t[1]);
    if (certified) word.className = 'word grad'; else word.style.color = c;
    txt.appendChild(word);
    cell.appendChild(txt);
    return cell;
  }

  /** The card's adoption cell: the gauge, the 0-100 score and the level word. */
  function adoptionCell(pct, theme, uid) {
    var cell = h('div', 'cell');
    cell.appendChild(gauge(pct, 40, theme, uid));
    var txt = h('div');
    txt.appendChild(h('div', 'kick', 'Adoption'));
    var on = pct != null && pct > 0;
    var big = h('div', on ? 'big grad' : 'big new', on ? String(pct) : 'New');
    if (on) big.appendChild(h('small', null, '/100'));
    txt.appendChild(big);
    txt.appendChild(on ? h('div', 'word grad', adoptionWord(pct)) : h('div', 'word new', 'no signal yet'));
    cell.appendChild(txt);
    return cell;
  }

  var uidSeq = 0;

  function draw(host, res) {
    var light = host.getAttribute('data-theme') === 'light';
    var theme = light ? THEME.light : THEME.dark;
    var card = host.getAttribute('data-size') === 'card';
    var root = host.shadowRoot || host.attachShadow({ mode: 'open' });
    while (root.firstChild) root.removeChild(root.firstChild);
    if (SHEET && 'adoptedStyleSheets' in root) {
      root.adoptedStyleSheets = [SHEET];
    } else {
      root.appendChild(h('style', null, CSS));
    }
    var uid = ++uidSeq;

    var graded = res && res.status === 'graded' && typeof res.answer === 'string' &&
      has.call(PHRASE, res.answer) && num(res.trust_score) != null;
    var p = graded ? PHRASE[res.answer] : null;
    var color = p ? (light ? p.light : p.dark) : theme.muted;
    var trust = graded ? num(res.trust_score) : null;
    var adoption = graded ? num(res.adoption_score) : null;
    // The mark only ever sits beside Safe to connect.
    var certified = !!(graded && res.certified === true && res.answer === 'safe');

    var a = h('a', card ? 'card' : null);
    a.href = (res && typeof res.report_url === 'string' && res.report_url) || ORIGIN;
    a.target = '_blank';
    a.rel = 'noopener';
    a.style.cssText = '--bg:' + theme.bg + ';--sf:' + theme.surface + ';--b:' + theme.border +
      ';--t:' + theme.text + ';--m:' + theme.muted + ';--teal:' + theme.teal +
      ';--mag:' + theme.magenta + ';--c:' + color;

    var phrase = p ? p.text : 'Not checked yet';
    a.setAttribute('aria-label', 'AgentAvow: ' + phrase + (certified ? ', Certified' : '') +
      (graded ? ', trust score ' + trust + ' of 100, adoption score ' +
        (adoption != null ? adoption + ' of 100' : 'not measured yet') : '') + '. Open the report.');

    if (card) {
      var top = h('div', 'top');
      top.appendChild(h('span', 'dot'));
      top.appendChild(h('span', 'ph', phrase));
      a.appendChild(top);
      if (graded) {
        var pair = h('div', 'pair');
        pair.appendChild(trustCell(trust, certified, theme, light, uid));
        pair.appendChild(adoptionCell(adoption, theme, uid));
        a.appendChild(pair);
      } else {
        a.appendChild(h('div', 'empty', 'AgentAvow has not checked this tool. Open it to run a check.'));
      }
      var foot = h('div', 'foot');
      foot.appendChild(h('span', null, 'Same answer for everyone'));
      foot.appendChild(h('span', 'by', 'AgentAvow →'));
      a.appendChild(foot);
    } else {
      // Two groups that each stay on one line: on a narrow screen the marks and the
      // name wrap under the phrase together. Certified shows once, as the rosette in
      // the trust mark's place.
      var head = h('span', 'grp');
      head.appendChild(h('span', 'dot'));
      head.appendChild(h('span', 'ph', phrase));
      a.appendChild(head);
      var tail = h('span', 'grp tail');
      if (graded) {
        if (certified) {
          var cm = h('span', 'mk');
          cm.appendChild(rosette(trust, 24, false, theme, uid));
          cm.appendChild(h('span', 'lbl grad', 'Certified'));
          tail.appendChild(cm);
        } else {
          tail.appendChild(trustMini(trust, theme, light));
        }
        tail.appendChild(adoptionMini(adoption, theme, uid));
      }
      var brand = h('span', 'mk');
      brand.appendChild(h('span', 'sep', '|'));
      brand.appendChild(h('span', 'by', 'AgentAvow'));
      tail.appendChild(brand);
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
