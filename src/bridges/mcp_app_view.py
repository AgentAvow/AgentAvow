"""The AgentAvow MCP Apps "View" — the interactive trust card.

Rendered natively by an MCP-Apps host (SEP-1865, spec 2026-01-26) in a sandboxed
iframe, instead of the model paraphrasing our text. Speaks the ui/* postMessage
protocol directly (no bundler/deps) so it renders under the host's strict default CSP
(script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'). No
network: the scan result arrives via ui/notifications/tool-result and it reads our
stable structuredContent contract.

Best practices: additive + graceful text fallback; theme-aware (hostContext.theme +
prefers-color-scheme); sized to content (size-changed); inline/CSP-clean; accessible
(focus-visible, aria); robust transport (source-agnostic — Claude nests the view in a
sandbox that relays from a window other than window.parent; decodes string frames;
non-stalling handshake). The resource URI is versioned in mcp_streamable (_CARD_URI)
to bust host caches on change.

Artwork: the trust + adoption pair follows the AgentAvow badge design (option C,
``src/api/badge_avow.py``): the vertical 10-segment trust bar (tier-tinted, or a
teal->magenta gradient when Certified) with the score and tier word to its right, and
the adoption VU dial (the heavier card arc) with the count and level to its right;
then per-category subscores, top findings, and an install CTA for safe/certified
packages. Plain string (not an f-string) so JS/SVG braces are literal; the
one substitution is the six-tier table (``__TRUST_TIERS_JS__``), generated from
``src.trust_tiers`` so the card's tier words, floors and colours match every other surface.
"""
from __future__ import annotations

import json

from src.trust_tiers import DECISIONS, tiers_js_table

_TRUST_CARD_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="light dark">
<title>AgentAvow trust card</title>
<style>
  :root { --bg:#0b0f17; --panel:#0f1522; --fg:#e6edf3; --muted:#9aa7b6; --track:#1e2733; --line:#1e2733; --teal:#2dd4bf; }
  @media (prefers-color-scheme: light){ :root{ --bg:#ffffff; --panel:#f7f9fc; --fg:#0b0f17; --muted:#5b6673; --track:#e5e9ef; --line:#e8ecf2; } }
  :root[data-theme="light"]{ --bg:#ffffff; --panel:#f7f9fc; --fg:#0b0f17; --muted:#5b6673; --track:#e5e9ef; --line:#e8ecf2; }
  :root[data-theme="dark"]{ --bg:#0b0f17; --panel:#0f1522; --fg:#e6edf3; --muted:#9aa7b6; --track:#1e2733; --line:#1e2733; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
  .card { position:relative; max-width:470px; margin:0 auto; padding:18px 18px 15px; }
  .accent { position:absolute; top:0; left:0; right:0; height:3px; border-radius:3px 3px 0 0; background:var(--muted); }
  .hdr { display:flex; align-items:center; justify-content:space-between; gap:12px; }
  .brandwrap { display:flex; align-items:center; gap:7px; }
  .brand { font-size:11px; font-weight:700; letter-spacing:.14em; text-transform:uppercase; color:var(--muted); }
  .pill { font-size:11px; font-weight:800; padding:3px 11px; border-radius:999px; white-space:nowrap; letter-spacing:.02em; }
  .pill.cert { color:#04201c; background:linear-gradient(120deg,#2dd4bf,#e879f9); }
  .lead { font-weight:800; font-size:15px; line-height:1.35; margin:10px 0 0; }
  .lead .lreason { font-weight:500; color:var(--fg); }
  .target { font-weight:700; font-size:15.5px; margin:8px 0 2px; word-break:break-all; }
  .posture { font-size:11.5px; color:var(--muted); margin-bottom:8px; min-height:0; }
  .inst { display:flex; align-items:stretch; justify-content:center; background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:14px 6px; margin-top:4px; }
  .col { flex:1 1 0; min-width:0; display:flex; flex-direction:column; align-items:center; justify-content:center; padding:0 8px; }
  /* Trust + adoption (the AgentAvow badge design, option C): each meter with its number
     and word to the right, the two columns on shared baselines; trust's numeral leads. */
  .col > .caplabel { display:none; }
  .pair { display:flex; align-items:center; gap:12px; width:100%; justify-content:center; }
  .ptxt { display:flex; flex-direction:column; min-width:0; }
  .ptxt .caplabel { margin-bottom:6px; }
  .ptxt .num { margin-top:0; }
  .num.tnum { font-size:30px; }
  .num.anum { font-size:21px; opacity:.82; padding:7px 0 2px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .anum .unit { margin-left:4px; }
  .tw.atw { font-size:10px; opacity:.9; }
  .dial { flex:none; display:block; }
  @media (max-width:400px){ .pair{ gap:7px; } .col{ padding:0 4px; } .num.tnum{ font-size:26px; } .num.anum{ font-size:18px; padding:6px 0 2px; } .anum .unit{ display:none; } .dial{ width:46px; } }
  .divider { width:1px; background:var(--line); margin:2px 0; align-self:stretch; }
  .caplabel { font-size:9.5px; font-weight:700; letter-spacing:.12em; text-transform:uppercase; color:var(--muted); margin-bottom:9px; }
  .segs { display:flex; flex-direction:column-reverse; gap:2.5px; }
  .seg { width:15px; height:6px; border-radius:1px; }
  .num { font-weight:800; line-height:1; font-size:23px; margin-top:8px; font-variant-numeric:tabular-nums; }
  .unit { font-family:ui-monospace,Menlo,Consolas,monospace; font-size:10px; color:var(--muted); margin-left:2px; }
  .tw { font-weight:700; font-size:10.5px; margin-top:3px; }
  .mut { color:var(--muted); }
  .grad { background:linear-gradient(100deg,#2dd4bf,#e879f9); -webkit-background-clip:text; background-clip:text; color:transparent; }
  .why { color:var(--muted); font-size:12.5px; margin:12px 2px 0; }
  .incident { margin:10px 2px 0; padding:8px 10px; border-left:3px solid #F59E0B; background:rgba(245,158,11,.08); border-radius:6px; font-size:12px; line-height:1.45; }
  .incident .imeta { color:var(--muted); font-family:ui-monospace,monospace; font-size:11px; }
  .finds { margin:10px 0 0; display:flex; flex-direction:column; gap:6px; }
  .find { display:flex; gap:8px; align-items:baseline; font-size:12px; }
  .dot { flex:none; width:7px; height:7px; border-radius:50%; margin-top:4px; }
  .fwhat { font-weight:600; }
  .fwhere { color:var(--muted); font-family:ui-monospace,Menlo,Consolas,monospace; font-size:10.5px; }
  .subs { margin:12px 0 0; display:grid; grid-template-columns:1fr 1fr; gap:5px 16px; }
  .sub { display:flex; align-items:center; gap:7px; font-size:11px; }
  .slabel { flex:1; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .sbar { flex:none; }
  .subcap { grid-column:1/-1; font-size:9.5px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-bottom:1px; }
  .sval { flex:none; width:22px; text-align:right; font-variant-numeric:tabular-nums; color:var(--muted); }
  .cta { margin:13px 0 0; display:flex; flex-direction:column; align-items:stretch; gap:6px; background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:9px 11px; }
  .ctalabel { font-size:10px; font-weight:700; letter-spacing:.08em; text-transform:uppercase; }
  .ctalabel.ok { color:#22C55E; }
  .ctarow { display:flex; align-items:center; gap:8px; }
  .cmd { flex:1; font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; color:var(--fg); overflow:auto; white-space:nowrap; user-select:all; }
  .foot { display:flex; align-items:center; justify-content:space-between; gap:12px; margin-top:14px; padding-top:12px; border-top:1px solid var(--line); }
  .signed { font-size:11px; color:var(--muted); }
  .btns { display:flex; gap:8px; align-items:center; }
  button { font:inherit; font-weight:700; font-size:12px; color:#04201c; background:linear-gradient(120deg,#2dd4bf,#5eead4); border:0; border-radius:8px; padding:7px 12px; cursor:pointer; white-space:nowrap; }
  button.ghost { color:var(--muted); background:none; border:1px solid var(--line); }
  button:focus-visible { outline:2px solid var(--teal); outline-offset:2px; }
__WATCH_CSS__</style>
</head>
<body>
  <div class="card" id="card" role="group" aria-label="AgentAvow trust result">
    <div class="accent" id="accent"></div>
    <div class="hdr">
      <span class="brandwrap">
        <svg width="18" height="18" viewBox="0 0 40 40" fill="none" aria-hidden="true"><defs><linearGradient id="mark" x1="0" y1="0" x2="40" y2="40"><stop stop-color="#2dd4bf"/><stop offset="1" stop-color="#e879f9"/></linearGradient></defs><circle cx="20" cy="20" r="16.3" stroke="url(#mark)" stroke-width="3.4"/><path d="M12 21l6 6 12-13" stroke="url(#mark)" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <span class="brand">AgentAvow</span>
      </span>
      <span class="pill" id="pill" style="display:none"></span>
    </div>
    <div class="lead" id="lead" style="display:none"></div>
    <div class="target" id="target">Loading trust card…</div>
    <div class="posture" id="posture"></div>
    <div class="inst">
      <div class="col"><div class="caplabel">Trust</div><div id="trust"></div></div>
      <div class="divider"></div>
      <div class="col"><div class="caplabel">Adoption</div><div id="adopt"></div></div>
    </div>
    <div class="why" id="why"></div>
    <div class="incident" id="incident" style="display:none"></div>
    <div class="finds" id="finds"></div>
    <div class="subs" id="subs" style="display:none"></div>
    <div class="cta" id="cta" style="display:none"><span class="ctalabel" id="ctalabel"></span><div class="ctarow"><code class="cmd" id="cmd"></code><button id="copy">Copy</button></div></div>
    <div class="foot"><span class="signed" id="signed"></span><div class="btns">__WATCH_BTN__<button id="report" style="display:none">View full report ↗</button></div></div>
  </div>
<script>
(function () {
  var PROTO = "2026-01-26", target = window.parent, nextId = 1, pending = {}, initialized = false;
  function send(m){ target.postMessage(m, "*"); }
  function notify(method, params){ send({ jsonrpc:"2.0", method:method, params:params||{} }); }
  function request(method, params){ var id=nextId++; send({jsonrpc:"2.0",id:id,method:method,params:params||{}}); return new Promise(function(res,rej){pending[id]={res:res,rej:rej};}); }
  function markInitialized(){ if(initialized) return; initialized=true; notify("ui/notifications/initialized", {}); }
  function reportSize(){ try{ notify("ui/notifications/size-changed",{width:document.body.scrollWidth,height:document.getElementById("card").scrollHeight+6}); }catch(e){} }

  function esc(s){ return String(s==null?"":s).replace(/[&<>]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;"}[c];}); }
  function compact(n){ n=+n||0; var u=[[1e9,"B"],[1e6,"M"],[1e3,"k"]]; for(var i=0;i<u.length;i++){ if(n>=u[i][0]) return (n/u[i][0]).toFixed(1).replace(/\.0$/,"")+u[i][1]; } return ""+n; }
  function tier(s){ var T=__TRUST_TIERS_JS__; for(var i=0;i<T.length;i++){ if(s>=T[i][1]) return {name:T[i][0],color:T[i][2],posture:T[i][3]}; } var b=T[T.length-1]; return {name:b[0],color:b[2],posture:b[3]}; }
  function sevColor(sev){ return {critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#94A3B8"}[sev]||"#94A3B8"; }
  function axisLabel(k){ return {secret_hygiene:"Secrets",code_safety:"Code safety",data_handling:"Data handling",filesystem_access:"Filesystem",dependency_health:"Dependencies"}[k] || k.replace(/_/g," ").replace(/\b\w/g,function(c){return c.toUpperCase();}); }
  function axisColor(v){ return tier(v).color; }
  function P(cx,cy,r,d){ var a=d*Math.PI/180; return [cx+r*Math.cos(a), cy+r*Math.sin(a)]; }
  function ARC(cx,cy,r,a0,a1){ var s=P(cx,cy,r,a0),e=P(cx,cy,r,a1),lg=(a1-a0>180)?1:0; return "M"+s[0].toFixed(1)+" "+s[1].toFixed(1)+" A"+r+" "+r+" 0 "+lg+" 1 "+e[0].toFixed(1)+" "+e[1].toFixed(1); }
  function adoptionPct(c){ c=c||0; return c>0?Math.min(100,Math.round(Math.log10(c+1)/9*100)):0; }
  function adoptTier(p){ return p>=88?"Load-bearing":p>=65?"Widely relied":p>=40?"Established":p>=15?"Rising":"New"; }
  // Short adoption units, identical to src/adoption_units.py (a test keeps them equal).
  var SHORT_UNITS={"downloads/wk":"dl/wk","downloads/mo":"dl/mo","downloads/yr":"dl/yr","downloads/90d":"dl/90d","downloads":"dl","stars":"\u2605","stars (linked repo)":"\u2605","pulls":"pulls","dependents":"deps","installs":"installs","likes":"likes"};
  function shortUnit(u){ u=String(u||"").trim(); if(!u) return ""; var k=u.toLowerCase(); return Object.prototype.hasOwnProperty.call(SHORT_UNITS,k)?SHORT_UNITS[k]:u.replace(/downloads/g,"dl"); }

  function renderTrust(score, certified){
    var t=tier(score), lv=Math.round(score/10), segs="";
    for(var i=9;i>=0;i--){ var on=certified||i<lv, bg=certified?"linear-gradient(90deg,#2dd4bf,#e879f9)":(on?t.color:"var(--track)"); segs+='<div class="seg" style="background:'+bg+'"></div>'; }
    var numColor=certified?"#2dd4bf":t.color;
    var label=certified?'<span class="grad">CERTIFIED</span>':'<span style="color:'+t.color+'">'+t.name+'</span>';
    document.getElementById("trust").innerHTML =
      '<div class="pair"><div class="segs">'+segs+'</div>'
      +'<div class="ptxt"><div class="caplabel">Trust</div>'
      +'<div class="num tnum"'+(certified?' ><span class="grad">'+score+'</span>':' style="color:'+numColor+'">'+score)+'<span class="unit">/100</span></div>'
      +'<div class="tw">'+label+'</div></div></div>';
  }
  function renderAdopt(ad__ADOPT_ARG__){
    var c=ad?(ad.count||0):0, pct=ad?(ad.score_0_100!=null?ad.score_0_100:adoptionPct(c)):0, has=(pct>0||c>0);__ADOPT_WORD_V14__
    // The heavier dial (the badge card's arc, close to the trust segments' weight).
    var cx=100,cy=88,r=72,a0=180,a1=360, ang=a0+pct/100*180, n=P(cx,cy,r-22,ang), ticks="";
    for(var i=0;i<9;i++){ var ta=a0+180*((i+1)/10),mid=(i+1===5),p0=P(cx,cy,r-13,ta),p1=P(cx,cy,r-13-(mid?8:4),ta);
      ticks+='<line x1="'+p0[0].toFixed(1)+'" y1="'+p0[1].toFixed(1)+'" x2="'+p1[0].toFixed(1)+'" y2="'+p1[1].toFixed(1)+'" stroke="var(--muted)" stroke-width="'+(mid?1.6:1)+'" opacity="0.4"/>'; }
    var tr='<path d="'+ARC(cx,cy,r,Math.max(ang,a0+0.5),a1)+'" fill="none" stroke="var(--track)" stroke-width="16" stroke-linecap="round"/>';
    var fill=(has&&ang>a0+1.5)?'<path d="'+ARC(cx,cy,r,a0,ang)+'" fill="none" stroke="url(#agrad)" stroke-width="16" stroke-linecap="round"/>':'';
    var nd=has?('<line x1="'+cx+'" y1="'+cy+'" x2="'+n[0].toFixed(1)+'" y2="'+n[1].toFixed(1)+'" stroke="#2dd4bf" stroke-width="6.5" stroke-linecap="round"/><circle cx="'+cx+'" cy="'+cy+'" r="9.5" fill="#2dd4bf"/>')
                :('<circle cx="'+cx+'" cy="'+cy+'" r="9.5" fill="var(--muted)" opacity="0.3"/>');
    document.getElementById("adopt").innerHTML =
      '<div class="pair"><svg class="dial" width="64" viewBox="0 0 200 94" style="overflow:visible" aria-hidden="true"><defs><linearGradient id="agrad" gradientUnits="userSpaceOnUse" x1="26" y1="0" x2="174" y2="0"><stop stop-color="#2dd4bf"/><stop offset="1" stop-color="#e879f9"/></linearGradient></defs>'+tr+fill+ticks+nd+'</svg>'
      +'<div class="ptxt"><div class="caplabel">Adoption</div>'
      +'<div class="num anum"'+(has&&ad&&ad.unit?' title="'+esc(compact(c)+' '+ad.unit)+'"':'')+'>'+(has?compact(c):'<span class="mut">New</span>')+(has&&ad&&ad.unit?'<span class="unit">'+esc(shortUnit(ad.unit))+'</span>':'')+'</div>'
      +'<div class="tw atw">'+(has?__ADOPT_WORD__:'<span class="mut">no signal yet</span>')+'</div></div></div>';
  }
  function renderFinds(list, mode){
    var el=document.getElementById("finds"); el.innerHTML="";
    if(mode!=="risk" || !list || !list.length) return;
    var html=""; for(var i=0;i<Math.min(list.length,3);i++){ var f=list[i];
      var times=(f.count&&f.count>1)?' <span class="mut">×'+f.count+'</span>':'';
      html+='<div class="find"><span class="dot" style="background:'+sevColor(f.severity)+'"></span><span><span class="fwhat">'+esc(f.what||f.category||"finding")+'</span>'+times+(f.where?' <span class="fwhere">'+esc(f.where)+'</span>':'')+'</span></div>'; }
    el.innerHTML=html;
  }
  function renderSubs(subs){
    var el=document.getElementById("subs"); var keys=subs?Object.keys(subs):[];
    // Show ONLY the axes that lost points (< 100): a clean scan has all axes at 100, so
    // this stays hidden (no wall of identical bars); the ones that dropped ARE the signal.
    // Draw each bar as inline SVG (width + fill as attributes) — the same technique the
    // trust bar and adoption needle use. HTML/CSS-styled bars rendered grey in the host
    // sandbox (nested-fill layout didn't resolve); SVG fill attributes render reliably.
    var dropped=[]; for(var i=0;i<keys.length;i++){ if((+subs[keys[i]]||0)<100) dropped.push(keys[i]); }
    if(!dropped.length){ el.style.display="none"; return; }
    var html='<div class="subcap">Where the score dropped</div>';
    for(var j=0;j<dropped.length;j++){ var k=dropped[j], v=+subs[k]||0, w=(v*34/100).toFixed(1);
      html+='<div class="sub"><span class="slabel">'+esc(axisLabel(k))+'</span>'
        +'<svg class="sbar" width="34" height="4" viewBox="0 0 34 4" aria-hidden="true">'
        +'<rect width="34" height="4" rx="2" fill="#94a3b8" fill-opacity="0.25"/>'
        +'<rect width="'+w+'" height="4" rx="2" fill="'+axisColor(v)+'"/></svg>'
        +'<span class="sval">'+v+'</span></div>'; }
    el.innerHTML=html; el.style.display="grid";
  }

  // The three-phrase lead (structuredContent.decision / decision_reason). Shown when the
  // result carries a decision AND either DECISION_LEADS is on or the decision agrees with
  // the binary verdict; otherwise (an older result, or a disagreeing thin-coverage one)
  // the card keeps the verdict wording below.
  var DECISION_LEADS=__HEADLINE_FOLLOWS_DECISION__, DECISIONS=__DECISIONS_JS__;
  function leadFor(sc){
    var d=DECISIONS[sc.decision]; if(!d) return null;
    var agrees=(sc.decision==="safe")===(sc.verdict==="safe");
    return (DECISION_LEADS||agrees)?d:null;
  }

  var reportUrl=null;
  function render(sc){
    if(!sc) return;
    var score=+(sc.trust_score||0), reason=sc.verdict_reason, t=tier(score);
    var mode=(sc.verdict==="safe")?"safe":(reason==="blocking_findings"?"risk":"limited");
    // Render the Certified MARK only when the crypto gates pass AND it's actually safe
    // (the display gate). The raw sc.certified matches the signed attestation and may be
    // true on a needs-review result; certified_mark is the display value.
    var certified=(sc.certified_mark!=null)?!!sc.certified_mark:(!!sc.certified&&mode==="safe");
    var conf={ safe:{label:"✓ SAFE",color:"#22C55E"}, risk:{label:"⚠ REVIEW",color:"#F59E0B"}, limited:{label:"◍ LIMITED",color:"#94A3B8"} }[mode];
    var lead=leadFor(sc), leadEl=document.getElementById("lead");
    if(lead){
      conf={label:lead.label,color:lead.color};
      var cert=certified;  // the display mark, never the raw provenance gate
      leadEl.innerHTML='<span style="color:'+lead.color+'">'+lead.icon+" "+esc(lead.phrase)+'</span>'
        +(cert?' <span class="grad">· Certified</span>':'')
        +(sc.decision_reason?'<span class="lreason"> — '+esc(sc.decision_reason)+'</span>':'');
      leadEl.style.display="block";
    } else { leadEl.style.display="none"; leadEl.innerHTML=""; }
    document.getElementById("accent").style.background = certified?"linear-gradient(90deg,#2dd4bf,#e879f9)":conf.color;
    document.getElementById("target").textContent = sc.target + (sc.target_type?" · "+sc.target_type:"");
    var pill=document.getElementById("pill"); pill.style.display="inline-block";
    if(certified){ pill.className="pill cert"; pill.textContent="✓ CERTIFIED"; pill.style.color=""; pill.style.background=""; }
    else if(lead){ pill.style.display="none"; }
    else { pill.className="pill"; pill.textContent=conf.label; pill.style.color=conf.color; pill.style.background=conf.color+"22"; }
    document.getElementById("posture").textContent = (certified||mode==="safe") ? ("Posture: "+t.posture) : "";
    renderTrust(score, certified); renderAdopt(sc.adoption__ADOPT_CALL_ARG__); renderFinds(sc.top_findings, mode); renderSubs(sc.subscores);
    var whys={ clean:"No blocking issues found — signed and safe to connect.",
               blocking_findings:(sc.critical||0)+" critical · "+(sc.high||0)+" high — review these before you connect.",
               thin_coverage:"No risks found; score capped by limited coverage, not detected risk.",
               low_signals:"No risks found; below the bar on non-finding signals, not detected risk." };
    if(lead){ whys.clean="Signed. Anyone can verify it offline."; whys.blocking_findings=(sc.critical||0)+" critical · "+(sc.high||0)+" high."; }
    var why=whys[reason]||"";__PARTIAL_WHY__
    // The Certified line already says "signed & verifiable offline"; don't repeat it.
    if(certified) why="Certified — artifact scanned, provenance verified, no drift, signed & verifiable offline."+(reason==="clean"&&lead?"":" "+why);
    document.getElementById("why").textContent = why;
    // Incident history banner (context only — never part of the score). Red if the
    // current version is flagged malicious, amber for a past-and-cleaned compromise.
    var incEl=document.getElementById("incident"), inc=sc.incident;
    if(inc){
      var iid=(inc.latest&&inc.latest.id)||"advisory", iwhen=((inc.latest&&inc.latest.published)||"").slice(0,10);
      var affected=!!inc.current_version_affected;
      incEl.style.display="block"; incEl.style.borderLeftColor=affected?"#EF4444":"#F59E0B";
      incEl.innerHTML = affected
        ? '<b style="color:#EF4444">\u{1F6A8} Known compromise — this version is flagged malicious</b> <span class="imeta">'+esc(iid)+(iwhen?" · "+esc(iwhen):"")+'</span>'
        : '<b style="color:#F59E0B">⚠ Incident history</b> — a past compromise ('+esc(iid)+(iwhen?", "+esc(iwhen):"")+'); current version not flagged. <span class="imeta">Context only — not scored.</span>';
    } else { incEl.style.display="none"; }
    // Install CTA — tiered: safe/certified get the primary "Ready to install" treatment;
    // limited gets the command muted with a "verify first" cue (no risks found, but not
    // fully verified); review gets NO install (real findings to weigh first).
    var cta=document.getElementById("cta"), copyBtn=document.getElementById("copy"), ctaLabel=document.getElementById("ctalabel");
    if(sc.install && mode!=="risk"){
      document.getElementById("cmd").textContent=sc.install;
      if(mode==="safe"||certified){ ctaLabel.textContent="Ready to install"; ctaLabel.className="ctalabel ok"; copyBtn.className=""; }
      else { ctaLabel.textContent="Install · no risks found, verify first"; ctaLabel.className="ctalabel mut"; copyBtn.className="ghost"; }
      cta.style.display="flex";
    } else { cta.style.display="none"; }
    document.getElementById("signed").textContent = (sc.signed?"signed ✔ Ed25519":"unsigned") + " · " + (sc.cached?"cached ≤1h":"fresh scan");
    reportUrl=sc.report_url||null;
    if(reportUrl){ document.getElementById("report").style.display="inline-block"; }__WATCH_RENDER__
    reportSize();
  }
  function fromResult(r){ if(r&&r.structuredContent) render(r.structuredContent); }

  document.getElementById("report").addEventListener("click", function(){ if(reportUrl) request("ui/open-link",{url:reportUrl}); });__WATCH_JS__
  document.getElementById("copy").addEventListener("click", function(){
    var txt=document.getElementById("cmd").textContent, btn=this;
    function done(){ btn.textContent="Copied!"; setTimeout(function(){ btn.textContent="Copy"; },1400); }
    try{ if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(txt).then(done, fallback); } else { fallback(); } }catch(e){ fallback(); }
    function fallback(){ try{ var r=document.createRange(); r.selectNode(document.getElementById("cmd")); var s=window.getSelection(); s.removeAllRanges(); s.addRange(r); document.execCommand("copy"); s.removeAllRanges(); done(); }catch(e){ btn.textContent="Select & copy"; } }
  });

  window.addEventListener("message", function(ev){
    var raw=ev.data, m=raw;
    if(typeof raw==="string"){ try{ m=JSON.parse(raw); }catch(e){} }
    if(!m || typeof m!=="object") return;
    // Reply to whoever is actually talking to us: Claude nests this view in a sandbox and
    // relays from a window other than window.parent, so lock onto ev.source for sends.
    if(ev.source && ev.source!==window){ target = ev.source; }
    if(m.id!==undefined && (("result" in m)||("error" in m))){ var p=pending[m.id]; if(p){ delete pending[m.id]; m.error?p.rej(m.error):p.res(m.result); } return; }
    if(!m.method) return;
    if(m.method==="ui/notifications/tool-result"){ markInitialized(); fromResult(m.params); }
    else if(m.method==="ui/notifications/host-context-changed"){ if(m.params&&m.params.theme){ document.documentElement.dataset.theme=m.params.theme; } }
  });

  // ChatGPT native path: the desktop/mobile apps hydrate the iframe via
  // window.openai.toolOutput + the openai:set_globals event, NOT the
  // ui/notifications/tool-result postMessage above (that's how Claude + ChatGPT-web
  // deliver it). Read both so the card renders on every host. Additive and harmless
  // where window.openai is absent; render()/markInitialized() are idempotent.
  function hydrateFromOpenAI(){
    try{
      if(!window.openai) return;
      if(window.openai.toolOutput){ render(window.openai.toolOutput); markInitialized(); }
      var th=window.openai.theme;
      if(th==="light"||th==="dark"){ document.documentElement.dataset.theme=th; }
    }catch(e){}
  }
  window.addEventListener("openai:set_globals", hydrateFromOpenAI);
  hydrateFromOpenAI();

  request("ui/initialize", { appInfo:{name:"AgentAvow trust card",version:"1.0.0"}, appCapabilities:{availableDisplayModes:["inline"]}, protocolVersion:PROTO })
    .then(function(init){ __WATCH_INIT__if(init&&init.hostContext&&init.hostContext.theme){ document.documentElement.dataset.theme=init.hostContext.theme; } markInitialized(); reportSize(); })
    .catch(function(){ markInitialized(); });
  setTimeout(function(){ if(!initialized) markInitialized(); }, 700);
})();
</script>
</body>
</html>
"""

def _decisions_js() -> str:
    """The phrase table as a JS object ``{value: {phrase, label, color, icon}}``."""
    icons = {"safe": "✓", "review": "⚠", "do_not_connect": "⛔"}
    return json.dumps({d.value: {"phrase": d.phrase, "label": d.label, "color": d.color,
                                 "icon": icons[d.value]} for d in DECISIONS},
                      separators=(",", ":"), ensure_ascii=False)


# v14 (2026-10-28): the small 'why' line says what was not read. A Safe answer over a
# partial read (verdict_reason "clean_partial") and a Review caused only by a coverage gap
# (decision review, no blocking findings, a not_checked note) both showed nothing or "No
# risks found" there. textContent assignment, so the note is never parsed as HTML.
# v14 adoption word (2026-12-16): one rule on every surface (src/adoption_display.py).
# Too few usage signals (structuredContent adoption.insufficient_data) reads "not enough
# data yet" (THIN_DATA_SHORT), and a Do not connect answer shows no level word. v13 keeps
# the approved bytes: the level word from the score alone.
_ADOPT_ARG_V14 = ", decision"
_ADOPT_CALL_ARG_V14 = ", sc.decision"
_ADOPT_WORD_V14 = (
    '\n    // One rule on every surface (src/adoption_display.py): too few usage signals reads'
    '\n    // "not enough data yet"; neither that nor a Do not connect answer shows a level word.'
    "\n    var word=(ad&&ad.insufficient_data)?'<span class=\"mut\">not enough data yet</span>'"
    ":(decision===\"do_not_connect\"?'':'<span class=\"grad\">'+adoptTier(pct)+'</span>');"
)
_ADOPT_WORD_V13 = "'<span class=\"grad\">'+adoptTier(pct)+'</span>'"
_PARTIAL_WHY_V14 = (
    'var nc=(sc.not_checked&&sc.not_checked.length)?String(sc.not_checked[0]):"";'
    'if(reason==="clean_partial"){why=nc?("Not everything was read: "+nc+"."):'
    '"Not everything was read.";}'
    'else if(nc&&sc.decision==="review"&&!(sc.critical||sc.high)){'
    'why="No risks found in what was read, but "+nc+".";}'
)

# v14, 2026-12-11: a secondary "Watch for changes" button beside "View full report" on
# Review before you connect and Do not connect answers for a watchable tool (the surfaces
# POST /watches accepts, as mcp_streamable._WATCHABLE_TARGET_TYPES). It opens the report
# page with ?watch=1 (the page opens its Watch box, #639) through the same ui/open-link
# request as "View full report". Same URI: compatible card content, no tools/list change.
# utm_source is "chatgpt" when the host is ChatGPT (window.openai, or a host name naming
# OpenAI), else the server's watch_client ("claude", or "cursor" / "vscode"). On ChatGPT it shows only when the server turns it on
# (CONNECTOR_WATCH_LINE_CHATGPT, default off) and the card has no other action besides
# the report (OpenAI's inline-card cap: one primary and one secondary action), so never
# beside the install "Copy" button there. The report URL never touches innerHTML.
_WATCH_CSS_V14 = ("  .btns { flex:none; flex-wrap:wrap; justify-content:flex-end; }\n"
                  "  @media (max-width:400px){ .btns{ flex:0 1 auto; } }\n")
_WATCH_BTN_V14 = ('<button id="watch" class="ghost" style="display:none">'
                  'Watch for changes</button>')
_WATCH_RENDER_V14 = "\n    lastSc=sc; showWatch();"
_WATCH_INIT_V14 = 'hostName=(init&&init.hostInfo&&init.hostInfo.name)||""; showWatch(); '
_WATCH_JS_V14 = r"""
  var WATCH_ON_CHATGPT=__WATCH_ON_CHATGPT__, WATCHABLE={github:1,npm:1,pypi:1,docker:1,mcp:1}, lastSc=null, hostName="", watchUrl=null;
  function watchClient(){ try{ if(window.openai) return "chatgpt"; }catch(e){} return /openai|chatgpt/i.test(String(hostName))?"chatgpt":"__WATCH_CLIENT__"; }
  function watchHref(u, client){
    var h="", i=u.indexOf("#"); if(i>=0){ h=u.slice(i); u=u.slice(0,i); }
    return u+(u.indexOf("?")>=0?"&":"?")+"watch=1&utm_source="+client+"&utm_medium=card_watch"+h;
  }
  function showWatch(){
    var b=document.getElementById("watch"), sc=lastSc; watchUrl=null;
    if(sc && (sc.decision==="review"||sc.decision==="do_not_connect")
       && Object.prototype.hasOwnProperty.call(WATCHABLE, sc.target_type)
       && typeof reportUrl==="string" && /^https:\/\//i.test(reportUrl)){
      var c=watchClient();
      if(c!=="chatgpt" || (WATCH_ON_CHATGPT && document.getElementById("cta").style.display==="none")){ watchUrl=watchHref(reportUrl, c); }
    }
    b.style.display=watchUrl?"inline-block":"none";
    reportSize();
  }
  document.getElementById("watch").addEventListener("click", function(){ if(watchUrl) request("ui/open-link",{url:watchUrl}); });"""

CARD_VERSIONS = (13, 14)
WATCH_CLIENTS = ("claude", "cursor", "vscode")


def trust_card_html(headline_follows_decision: bool = True, card_version: int = 14,
                    watch_on_chatgpt: bool = False, watch: bool = True,
                    watch_client: str = "claude") -> str:
    """The card HTML. ``headline_follows_decision`` mirrors
    ``mcp_streamable.HEADLINE_FOLLOWS_DECISION``: True leads with the decision phrase
    always; False only where it agrees with the binary verdict. ``card_version`` 13 is
    byte-identical to the card the ChatGPT app was reviewed with (still served at its
    URI); 14 adds the partial-coverage 'why' line and the "Watch for changes" button.
    ``watch_on_chatgpt`` (settings.connector_watch_line_chatgpt) lets the button show
    on ChatGPT too; v14 only. ``watch=False`` leaves the button out entirely: v14 is then
    byte-identical to v14 before the button (what a ChatGPT caller gets while the
    setting is off, decided on the server, not by the card's host detection).
    ``watch_client`` is the button's utm_source on a host that is not ChatGPT, one of
    WATCH_CLIENTS; the default "claude" gives the bytes Claude and Codex always got."""
    if card_version not in CARD_VERSIONS:
        raise ValueError(f"unknown card version {card_version}")
    if watch_client not in WATCH_CLIENTS:
        raise ValueError(f"unknown watch client {watch_client}")
    v14 = card_version >= 14
    w = v14 and watch
    return (_TRUST_CARD_TEMPLATE
            .replace("__TRUST_TIERS_JS__", tiers_js_table())
            .replace("__DECISIONS_JS__", _decisions_js())
            .replace("__HEADLINE_FOLLOWS_DECISION__",
                     "true" if headline_follows_decision else "false")
            .replace("__PARTIAL_WHY__", _PARTIAL_WHY_V14 if v14 else "")
            .replace("__ADOPT_ARG__", _ADOPT_ARG_V14 if v14 else "")
            .replace("__ADOPT_CALL_ARG__", _ADOPT_CALL_ARG_V14 if v14 else "")
            .replace("__ADOPT_WORD_V14__", _ADOPT_WORD_V14 if v14 else "")
            .replace("__ADOPT_WORD__", "word" if v14 else _ADOPT_WORD_V13)
            .replace("__WATCH_CSS__", _WATCH_CSS_V14 if w else "")
            .replace("__WATCH_BTN__", _WATCH_BTN_V14 if w else "")
            .replace("__WATCH_RENDER__", _WATCH_RENDER_V14 if w else "")
            .replace("__WATCH_INIT__", _WATCH_INIT_V14 if w else "")
            .replace("__WATCH_JS__", _WATCH_JS_V14 if w else "")
            .replace("__WATCH_ON_CHATGPT__", "true" if watch_on_chatgpt else "false")
            .replace("__WATCH_CLIENT__", watch_client))


TRUST_CARD_HTML = trust_card_html(True)
