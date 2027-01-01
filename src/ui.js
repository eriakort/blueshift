// BlueShift — application UI (vanilla JS, no framework). The platform shell plus
// the SIEM analyst console. State lives in memory and the view is re-rendered on
// change; everything is driven by the deterministic model, so the UI stays a thin
// presentation layer over tested logic.
const Model = require('./model');
const Spl = require('./spl');
const Lab = require('./lab');

const $ = sel => document.querySelector(sel);
const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
const DISPOSITIONS = [
  { key: 'true-positive', label: 'True positive · escalate', hint: 'A real threat — escalate to an incident.' },
  { key: 'false-positive', label: 'False positive', hint: 'The detection fired but there is no real threat.' },
  { key: 'benign', label: 'Benign / expected', hint: 'Real activity, but authorized and expected.' }
];
const VERDICT_LABEL = { 'true-positive': 'a true positive', 'false-positive': 'a false positive', 'benign': 'benign / expected activity' };

const DEFAULT_SPL = 'index=auth action=failure | stats count dc(host) as hosts by user | sort -count';
const EXAMPLES = [
  'index=auth action=failure | stats count by user host | where count > 3 | sort -count',
  'signature=c2_beacon OR signature=large_outbound_transfer | table time host dest_ip bytes signature',
  'index=auth | top 5 user',
  'index=dlp | eval mb = round(bytes/1048576, 1) | sort -mb | table time host mb dest_ip',
  'EventCode IN (4624,4625) | stats count(eval(EventCode=4625)) as failures count by user | sort -failures',
  'index=auth action=failure | bin _time span=1h | stats count by _time signature',
  'alert_id=* | stats values(signature) as detections count by host'
];
const CHEAT = [
  ['search', 'index=auth action=failure host=FS-* bytes>1000', 'field=value, !=, <,>,<=,>=, wildcards (*), field IN (a,b), AND / OR / NOT, "quoted phrases", bare terms match the raw event.'],
  ['stats', 'stats count dc(user) as users sum(bytes) avg(bytes) by index', 'Aggregate. Funcs: count, dc, sum, avg, median, stdev, min, max, range, values, list, first, last. count(field) skips empty values; count(eval(x>1)) counts matches.'],
  ['bin', 'bin _time span=10m | stats count by _time user', 'Round time down into buckets (s, m, h, d) so you can count per interval.'],
  ['streamstats', 'sort 0 _time | streamstats time_window=10m count as n by src', 'Running totals in row order. Options: window=N, time_window=10m, current=f. Sort oldest first.'],
  ['eventstats', 'eventstats dc(src) as hosts by dest', 'Like stats, but keeps every event and adds the group total to it.'],
  ['where', 'where count > 10 AND like(host,"FS-%")', 'Filter on fields/aggregates. Text comparison is case-sensitive. Funcs: isnull, isnotnull, like, match, cidrmatch, in, len, round, if, case, coalesce.'],
  ['eval', 'eval mb = round(bytes/1048576, 1)', 'Compute a new field. Arithmetic + - * /, concat with ., and the where-functions.'],
  ['table / fields', 'table time host user action  ·  fields - _raw', 'Choose columns to show (table) or add/remove them (fields + / -).'],
  ['sort', 'sort 10 -count, host', 'Sort; -field descending, +field ascending, leading number limits rows.'],
  ['top / rare', 'top 10 user by host', 'Most / least common values with count and percent.'],
  ['head / tail / rename / dedup', 'dedup user | head 20 | rename host as asset', 'Trim rows, uniq by field(s), rename a field.']
];

const STATE = { env: null, seed: 1, view: 'triage', selected: null, filters: { severity: 'all', status: 'open', query: '' }, feedback: null, search: { query: DEFAULT_SPL, result: null, ran: false }, cheat: false, lab: { id: Lab.SCENARIOS[0].id, seed: 1, data: null, queries: {}, passed: {}, hints: {}, result: null, score: null, solution: false } };

// Progress is a convenience only: storage can be unavailable, so never depend on it.
const SAVE_KEY = 'blueshift-lab';
function saveLab() { try { localStorage.setItem(SAVE_KEY, JSON.stringify({ queries: STATE.lab.queries, passed: STATE.lab.passed })); } catch (e) { /* not saved */ } }
function loadLab() { try { const d = JSON.parse(localStorage.getItem(SAVE_KEY)) || {}; STATE.lab.queries = d.queries || {}; STATE.lab.passed = d.passed || {}; } catch (e) { /* start fresh */ } }
const fmtTime = t => new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ');

function newShift(seed) {
  STATE.seed = seed == null ? (Date.now() % 100000) : seed;
  STATE.env = Model.generateEnvironment(STATE.seed);
  STATE.selected = STATE.env.alerts[0] ? STATE.env.alerts[0].id : null;
  STATE.feedback = null;
  STATE.search.result = null; STATE.search.ran = false;
  render();
}
function runSearch() { STATE.search.result = Spl.runSpl(STATE.env.events, STATE.search.query); STATE.search.ran = true; render(); }

const MODULES = [
  { key: 'siem', glyph: '◈', name: 'SIEM', sub: 'Alert triage', active: true },
  { key: 'vuln', glyph: '◎', name: 'Vulnerability Mgmt', sub: 'Findings & remediation', soon: true },
  { key: 'soar', glyph: '⚙', name: 'SOAR', sub: 'Response playbooks', soon: true },
  { key: 'ai', glyph: '✦', name: 'AI Triage', sub: 'Assisted analysis', soon: true }
];

function render() {
  const env = STATE.env, s = Model.summarize(env);
  const shown = Model.filterAlerts(env, STATE.filters);
  const sel = env.alerts.find(a => a.id === STATE.selected) || shown[0] || null;
  if (sel) STATE.selected = sel.id;
  $('#app').innerHTML = `
    <div class="bs-shell">
      <aside class="bs-rail">
        <div class="bs-brand"><span class="bs-logo">◂▸</span><div><strong>BlueShift</strong><small>SOC analyst range</small></div></div>
        <div class="bs-rail-label">Modules</div>
        ${MODULES.map(m => `<button class="bs-mod${m.active ? ' active' : ''}${m.soon ? ' soon' : ''}" ${m.soon ? 'disabled' : ''} title="${m.soon ? 'Coming soon' : m.name}"><span class="bs-mod-glyph">${m.glyph}</span><span class="bs-mod-text"><b>${m.name}</b><small>${m.sub}</small></span>${m.soon ? '<span class="bs-soon">soon</span>' : ''}</button>`).join('')}
        <div class="bs-rail-foot">Fully simulated range<br>Seed #${env.seed}</div>
      </aside>
      <main class="bs-main">
        <header class="bs-top">
          <div><div class="bs-eyebrow">Security operations · SIEM</div><h1>${{ search: 'Search', lab: 'Detection lab' }[STATE.view] || 'Alert triage console'}</h1></div>
          <div class="bs-top-actions">
            <div class="bs-score" title="Your triage accuracy this shift"><span>Accuracy</span><strong>${s.accuracy == null ? '—' : s.accuracy + '%'}</strong><small>${s.correct}/${s.closed} graded</small></div>
            <button class="bs-btn" id="bsNewShift">↻ New shift</button>
          </div>
        </header>
        <nav class="bs-subtabs">
          <button class="bs-subtab${STATE.view === 'triage' ? ' active' : ''}" data-view="triage">◈ Alert triage</button>
          <button class="bs-subtab${STATE.view === 'search' ? ' active' : ''}" data-view="search">⌕ Search · SPL</button>
          <button class="bs-subtab${STATE.view === 'lab' ? ' active' : ''}" data-view="lab">⚑ Detection lab</button>
        </nav>
        ${STATE.view === 'lab' ? labBody() : STATE.view === 'search' ? searchBody() : triageBody(s, shown, sel)}
      </main>
    </div>`;
  wire();
}

function triageBody(s, shown, sel) {
  return `
    <section class="bs-kpis">
      <article class="bs-kpi"><span>Open alerts</span><strong>${s.open}</strong><em>${s.total} this shift</em></article>
      <article class="bs-kpi k-critical"><span>Critical</span><strong>${s.bySev.critical}</strong></article>
      <article class="bs-kpi k-high"><span>High</span><strong>${s.bySev.high}</strong></article>
      <article class="bs-kpi k-medium"><span>Medium</span><strong>${s.bySev.medium}</strong></article>
      <article class="bs-kpi"><span>Closed</span><strong>${s.closed}</strong><em>${s.accuracy == null ? 'triage to score' : s.accuracy + '% correct'}</em></article>
    </section>
    <div class="bs-toolbar">
      <label>Severity <select id="bsSev">${['all', ...SEV_ORDER].map(v => `<option value="${v}"${STATE.filters.severity === v ? ' selected' : ''}>${v === 'all' ? 'All' : v[0].toUpperCase() + v.slice(1)}</option>`).join('')}</select></label>
      <label>Status <select id="bsStatus">${['open', 'all', 'new', 'investigating', 'closed'].map(v => `<option value="${v}"${STATE.filters.status === v ? ' selected' : ''}>${v[0].toUpperCase() + v.slice(1)}</option>`).join('')}</select></label>
      <input id="bsSearch" type="search" value="${esc(STATE.filters.query)}" placeholder="Search alerts, assets, log lines, techniques…"/>
      <span class="bs-count">${shown.length} shown</span>
    </div>
    <div class="bs-split">
      <section class="bs-queue" aria-label="Alert queue">${shown.map(a => queueRow(a, sel)).join('') || '<div class="bs-empty">No alerts match the current filters.</div>'}</section>
      <section class="bs-detail" aria-label="Alert detail">${sel ? detail(sel) : '<div class="bs-empty">Select an alert to investigate.</div>'}</section>
    </div>`;
}

function searchBody() {
  const r = STATE.search.result, n = STATE.env.events.length;
  return `
    <div class="bs-spl">
      <div class="bs-spl-bar">
        <span class="bs-spl-prompt">SPL</span>
        <textarea id="bsSpl" rows="2" spellcheck="false" placeholder="index=auth action=failure | stats count by user | sort -count">${esc(STATE.search.query)}</textarea>
        <button class="bs-btn primary" id="bsSplRun" title="Run (Ctrl/⌘+Enter)">▸ Search</button>
      </div>
      <div class="bs-spl-meta">
        <span>${n} events indexed this shift</span>
        <button class="bs-link" id="bsCheatToggle">${STATE.cheat ? 'Hide' : 'Show'} SPL reference</button>
      </div>
      <div class="bs-examples">${EXAMPLES.map(q => `<button class="bs-ex" data-ex="${esc(q)}">${esc(q.length > 58 ? q.slice(0, 56) + '…' : q)}</button>`).join('')}</div>
      ${STATE.cheat ? `<div class="bs-cheat">${CHEAT.map(([cmd, ex, desc]) => `<div class="bs-cheat-row"><code>${esc(cmd)}</code><div><b>${esc(ex)}</b><small>${esc(desc)}</small></div></div>`).join('')}</div>` : ''}
      <div class="bs-results">${resultView(r)}</div>
    </div>`;
}

function resultView(r) {
  if (!r) return '<div class="bs-empty">Run a search to see events and statistics from this shift’s index.</div>';
  if (!r.ok) return `<div class="bs-spl-error">✗ ${esc(r.error)}</div>`;
  if (!r.rows.length) return '<div class="bs-empty">No results. Broaden the search or check field names.</div>';
  const cols = r.columns.filter(c => r.rows.some(row => row[c] !== undefined));
  const head = cols.map(c => `<th>${esc(c)}</th>`).join('');
  const body = r.rows.slice(0, 200).map(row => `<tr>${cols.map(c => `<td${/^(count|percent|bytes|total|mean)$/.test(c) || typeof row[c] === 'number' ? ' class="num"' : ''}>${esc(row[c] == null ? '' : c === '_time' && typeof row[c] === 'number' ? fmtTime(row[c]) : row[c])}</td>`).join('')}</tr>`).join('');
  return `<div class="bs-result-head"><span class="bs-badge ${r.type === 'events' ? 'ev' : 'tbl'}">${r.type === 'events' ? 'events' : 'statistics'}</span><span>${r.rows.length} result${r.rows.length === 1 ? '' : 's'}${r.rows.length > 200 ? ' (showing 200)' : ''}</span></div>
    <div class="bs-table-wrap"><table class="bs-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

// ---- detection lab ----
const labQuery = () => { const L = STATE.lab; return L.queries[L.id] == null ? Lab.getScenario(L.id).starter : L.queries[L.id]; };
function labData() { const L = STATE.lab; if (!L.data || L.data.id !== L.id || L.data.seed !== L.seed) L.data = Lab.generateLab(L.id, L.seed); return L.data; }
function labBody() {
  const L = STATE.lab, sc = Lab.getScenario(L.id), d = labData(), shown = L.hints[L.id] || 0;
  return `
    <div class="bs-lab">
      <p class="bs-lab-intro">The logs here carry no labels. Write a rule that finds the attack and leaves normal activity alone. Scoring also uses ${Lab.UNSEEN} datasets you have not seen.</p>
      <div class="bs-lab-list">${Lab.SCENARIOS.map((x, i) => `<button class="bs-lab-pick${x.id === L.id ? ' active' : ''}" data-lab="${x.id}"><b>${i + 1}. ${esc(x.title)}</b><small>${L.passed[x.id] ? '✓ Passed' : 'Level ' + x.level}</small></button>`).join('')}</div>
      <section class="bs-lab-brief">
        <h2>${esc(sc.title)}</h2><div class="bs-detail-meta"><span class="bs-chip ghost">ATT&CK · ${esc(sc.technique)}</span></div>
        <p>${esc(sc.brief)}</p>
        <p>Your results must include the <code>${esc(sc.entity)}</code> column. That is what gets scored.</p>
        <details><summary>Fields in this data</summary><dl>${sc.fields.map(([f, x]) => `<dt>${esc(f)}</dt><dd>${esc(x)}</dd>`).join('')}</dl></details>
      </section>
      <textarea id="bsLabSpl" aria-label="Detection rule in SPL" rows="7" spellcheck="false" autocapitalize="off" autocorrect="off">${esc(labQuery())}</textarea>
      <div class="bs-lab-actions">
        <button class="bs-btn" id="bsLabRun">▸ Run search</button>
        <button class="bs-btn lab-score" id="bsLabScore">⚑ Score my rule</button>
        <button class="bs-btn" id="bsLabHint"${shown >= sc.hints.length ? ' disabled' : ''}>Hint (${shown}/${sc.hints.length})</button>
        <button class="bs-btn" id="bsLabNew">↻ New data</button>
        <button class="bs-link" id="bsLabSolution">${L.solution ? 'Hide' : 'Show'} example rule</button>
      </div>
      ${shown ? `<ol class="bs-lab-hints">${sc.hints.slice(0, shown).map(h => `<li>${esc(h)}</li>`).join('')}</ol>` : ''}
      ${L.solution ? `<div class="bs-lab-solution"><b>One rule that works</b><pre class="bs-log">${esc(sc.reference)}</pre><p><b>In real Splunk:</b> ${esc(sc.splunk)}</p></div>` : ''}
      ${scoreView(L.score)}
      <div class="bs-results">${L.result ? resultView(L.result) : `<div class="bs-empty">${d.events.length} events ready. Run your search to see what it returns.</div>`}</div>
    </div>`;
}
function scoreView(r) {
  if (!r) return '';
  if (!r.ok) return `<div class="bs-spl-error">✗ ${esc(r.error)}</div>`;
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  const list = (label, cls, xs) => xs.length ? `<h3 class="${cls}">${label}</h3><ul>${xs.slice(0, 8).map(x => `<li><code>${esc(x.value)}</code> ${esc(x.why)}</li>`).join('')}${xs.length > 8 ? `<li>and ${xs.length - 8} more</li>` : ''}</ul>` : '';
  const head = r.passed ? 'Passed. Your rule caught every attack with no false alarms.'
    : !r.caught ? 'Your rule has not caught an attack yet.'
    : !r.missed ? 'Every attack caught, but the rule needs tuning.'
    : 'Some attacks got past your rule.';
  const here = r.shown.caught.length + r.shown.missed.length;
  return `<div class="bs-lab-score ${r.passed ? 'good' : 'bad'}">
    <strong>${head}</strong>
    <p>Across ${r.datasets} datasets: ${r.caught} of ${plural(r.caught + r.missed, 'attack')} caught, ${plural(r.falseAlarms, 'false alarm')}.${r.precision == null ? '' : ` Precision ${r.precision}%, recall ${r.recall}%.`}</p>
    ${!r.passed && !r.shown.missed.length && !r.shown.falseAlarms.length ? '<p>It is perfect on the data you can see but not on unseen data. Look for a value or threshold that fits only this dataset, or press New data.</p>' : ''}
    <p class="bs-lab-sub">On the data you can see (${plural(here, 'attack')}):</p>
    ${list('Caught', 'ok', r.shown.caught)}${list('Missed', 'miss', r.shown.missed)}${list('False alarms', 'fa', r.shown.falseAlarms)}
  </div>`;
}
function wireLab() {
  const L = STATE.lab, ta = $('#bsLabSpl');
  const keep = () => { L.queries[L.id] = ta.value; saveLab(); };
  const run = () => { keep(); L.score = null; L.result = Spl.runSpl(labData().events, ta.value); render(); };
  ta.addEventListener('input', keep);
  ta.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  $('#bsLabRun').addEventListener('click', run);
  $('#bsLabScore').addEventListener('click', () => {
    keep(); L.score = Lab.scoreRule(L.id, ta.value, L.seed);
    L.result = L.score.ok ? Spl.runSpl(labData().events, ta.value) : null;
    if (L.score.passed) { L.passed[L.id] = true; saveLab(); }
    render();
  });
  $('#bsLabHint').addEventListener('click', () => { L.hints[L.id] = (L.hints[L.id] || 0) + 1; render(); });
  $('#bsLabNew').addEventListener('click', () => { L.seed++; L.score = L.result = null; render(); });
  $('#bsLabSolution').addEventListener('click', () => { L.solution = !L.solution; render(); });
  document.querySelectorAll('[data-lab]').forEach(b => b.addEventListener('click', () => { L.id = b.dataset.lab; L.score = L.result = null; L.solution = false; render(); }));
}

function queueRow(a, sel) {
  const stateDot = a.status === 'closed' ? (a.analystVerdict === a.truth ? 'ok' : 'bad') : a.status === 'investigating' ? 'wip' : '';
  return `<button class="bs-row sev-${a.severity}${sel && a.id === sel.id ? ' selected' : ''}${a.status === 'closed' ? ' closed' : ''}" data-alert="${a.id}">
    <span class="bs-sev sev-${a.severity}">${a.severity[0].toUpperCase()}</span>
    <span class="bs-row-main"><b>${esc(a.title)}</b><small>${esc(a.asset.hostname)} · ${esc(a.category)} · ${esc(a.techniqueId)} · ${a.minutesAgo}m ago</small></span>
    ${stateDot ? `<span class="bs-row-state ${stateDot}" title="${a.status}">${stateDot === 'ok' ? '✓' : stateDot === 'bad' ? '✗' : '●'}</span>` : ''}
  </button>`;
}

function detail(a) {
  const closed = a.status === 'closed';
  const fb = STATE.feedback && STATE.feedback.id === a.id ? STATE.feedback : null;
  return `
    <div class="bs-detail-head">
      <span class="bs-sev-badge sev-${a.severity}">${a.severity.toUpperCase()}</span>
      <div><h2>${esc(a.title)}</h2><div class="bs-detail-meta"><span class="bs-chip">${esc(a.category)}</span><span class="bs-chip ghost">ATT&CK · ${esc(a.techniqueId)} ${esc(a.technique)}</span><span class="bs-mono">${esc(a.id)}</span></div></div>
    </div>
    <div class="bs-asset-card">
      <div><span>Asset</span><b>${esc(a.asset.hostname)}</b></div>
      <div><span>Address</span><b class="bs-mono">${esc(a.asset.ip)}</b></div>
      <div><span>Role</span><b>${esc(a.asset.role)}</b></div>
      <div><span>Criticality</span><b class="crit-${a.asset.criticality}">${esc(a.asset.criticality)}</b></div>
      <div><span>Owner</span><b>${esc(a.asset.owner)}</b></div>
      <div><span>Detection</span><b>${esc(a.rule)}</b></div>
    </div>
    <div class="bs-section-label">Raw events</div>
    <pre class="bs-log">${a.events.map(e => esc(e)).join('\n')}</pre>
    <div class="bs-reco"><b>Recommended response</b><p>${esc(a.recommendation)}</p></div>
    ${fb ? `<div class="bs-feedback ${fb.correct ? 'good' : 'bad'}">${fb.correct ? '✓ Correct' : '✗ Not quite'} — this alert was <b>${esc(VERDICT_LABEL[fb.truth])}</b>. You called it <b>${esc(VERDICT_LABEL[fb.verdict])}</b>.</div>` : ''}
    <div class="bs-section-label">Disposition</div>
    ${closed
      ? `<div class="bs-closed-note">Closed as <b>${esc(VERDICT_LABEL[a.analystVerdict])}</b>. <button class="bs-link" data-reopen="${a.id}">Reopen</button></div>`
      : `<div class="bs-dispo">${DISPOSITIONS.map(d => `<button class="bs-btn dispo" data-dispo="${d.key}" data-alert="${a.id}" title="${esc(d.hint)}">${esc(d.label)}</button>`).join('')}${a.status !== 'investigating' ? `<button class="bs-btn ghost" data-ack="${a.id}">Start investigating</button>` : '<span class="bs-inv">● investigating</span>'}</div>`}
  `;
}

function wire() {
  $('#bsNewShift').addEventListener('click', () => newShift());
  document.querySelectorAll('.bs-subtab').forEach(b => b.addEventListener('click', () => { STATE.view = b.dataset.view; render(); }));
  if (STATE.view === 'search') { wireSearch(); return; }
  if (STATE.view === 'lab') { wireLab(); return; }
  $('#bsSev').addEventListener('change', e => { STATE.filters.severity = e.target.value; render(); });
  $('#bsStatus').addEventListener('change', e => { STATE.filters.status = e.target.value; render(); });
  const search = $('#bsSearch');
  search.addEventListener('input', e => { STATE.filters.query = e.target.value; render(); const n = $('#bsSearch'); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } });
  document.querySelectorAll('[data-alert]').forEach(b => b.addEventListener('click', e => {
    if (e.target.closest('[data-dispo],[data-ack],[data-reopen]')) return;
    STATE.selected = b.dataset.alert; STATE.feedback = null; render();
  }));
  document.querySelectorAll('[data-ack]').forEach(b => b.addEventListener('click', () => { Model.acknowledgeAlert(STATE.env, b.dataset.ack); render(); }));
  document.querySelectorAll('[data-reopen]').forEach(b => b.addEventListener('click', () => { Model.reopenAlert(STATE.env, b.dataset.reopen); STATE.feedback = null; render(); }));
  document.querySelectorAll('[data-dispo]').forEach(b => b.addEventListener('click', () => {
    const r = Model.triageAlert(STATE.env, b.dataset.alert, b.dataset.dispo);
    if (r.ok) STATE.feedback = { id: b.dataset.alert, correct: r.correct, truth: r.truth, verdict: b.dataset.dispo };
    render();
  }));
}

function wireSearch() {
  const ta = $('#bsSpl');
  ta.addEventListener('input', e => { STATE.search.query = e.target.value; });
  ta.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runSearch(); } });
  $('#bsSplRun').addEventListener('click', () => { STATE.search.query = ta.value; runSearch(); });
  $('#bsCheatToggle').addEventListener('click', () => { STATE.cheat = !STATE.cheat; render(); });
  document.querySelectorAll('[data-ex]').forEach(b => b.addEventListener('click', () => { STATE.search.query = b.dataset.ex; runSearch(); }));
}

function boot() { loadLab(); newShift(1); }
if (typeof document !== 'undefined') document.addEventListener('DOMContentLoaded', boot);
module.exports = { boot, STATE, newShift };
