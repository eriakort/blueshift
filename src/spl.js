// BlueShift — SPL (Search Processing Language): a Splunk-like, pipe-based query
// engine over the event index. Pure and deterministic. Supports an implicit
// `search` first stage plus a pipeline of commands:
//   search  stats  eventstats  streamstats  bin/bucket  where  eval
//   table/fields  rename  sort  head/tail  top  rare  dedup
// with the common functions (count, dc, sum, avg, min, max, values, list,
// round, lower, upper, len, if, coalesce, like, match, isnull, isnotnull, ...).

/* ----------------------------- shared helpers ----------------------------- */
const isNumeric = v => v !== '' && v != null && !isNaN(Number(v));
const num = v => Number(v);
const str = v => v == null ? '' : String(v);
const present = v => v != null && v !== '';
const wildcardToRe = (p, flags = 'i') => new RegExp('^' + str(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', flags);
function splitTopLevel(s, sep) {               // split on sep outside quotes/parens
  const out = []; let depth = 0, q = null, cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    if (c === '(') depth++; if (c === ')') depth--;
    if (c === sep && depth === 0) { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim() !== '' || out.length) out.push(cur);
  return out;
}

/* ----------------------------- search parser ------------------------------ */
// Tokenize a search expression into words, quoted strings, operators and parens.
function lexSearch(s) {
  const toks = []; let i = 0;
  const two = ['!=', '<=', '>=', '=~'];
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '(' || c === ')') { toks.push({ t: c }); i++; continue; }
    if (c === '"' || c === "'") { let j = i + 1, v = ''; while (j < s.length && s[j] !== c) v += s[j++]; i = j + 1; toks.push({ t: 'phrase', v }); continue; }
    const t2 = s.slice(i, i + 2);
    if (two.includes(t2)) { toks.push({ t: 'op', v: t2 }); i += 2; continue; }
    if (c === '=' || c === '<' || c === '>') { toks.push({ t: 'op', v: c }); i++; continue; }
    let j = i, w = '';
    while (j < s.length && !/[\s()"'=<>]/.test(s[j]) && s.slice(j, j + 2) !== '!=') { w += s[j++]; }
    i = j;
    const up = w.toUpperCase();
    if (up === 'AND' || up === 'OR' || up === 'NOT') toks.push({ t: up });
    else toks.push({ t: 'word', v: w });
  }
  return toks;
}
function parseSearch(expr) {
  const toks = lexSearch(expr); let p = 0;
  const peek = () => toks[p], eat = () => toks[p++];
  function parseOr() { let l = parseAnd(); while (peek() && peek().t === 'OR') { eat(); const r = parseAnd(); const a = l, b = r; l = ev => a(ev) || b(ev); } return l; }
  function parseAnd() {
    let l = parseNot();
    while (peek() && peek().t !== 'OR' && peek().t !== ')') {
      if (peek().t === 'AND') eat();
      const r = parseNot(); const a = l, b = r; l = ev => a(ev) && b(ev);
    }
    return l;
  }
  function parseNot() { if (peek() && peek().t === 'NOT') { eat(); const a = parseAtom(); return ev => !a(ev); } return parseAtom(); }
  function parseAtom() {
    const tk = peek();
    if (!tk) return () => true;
    if (tk.t === '(') { eat(); const e = parseOr(); if (peek() && peek().t === ')') eat(); return e; }
    if (tk.t === 'word' && toks[p + 1] && toks[p + 1].t === 'op') {
      const field = eat().v, op = eat().v;
      const vt = peek() && (peek().t === 'word' || peek().t === 'phrase') ? eat() : { v: '' };
      return comparison(field, op, vt.v);
    }
    // field IN (a, b, "c d") — list items may be separated by commas and/or spaces
    if (tk.t === 'word' && toks[p + 1] && toks[p + 1].t === 'word' && /^in$/i.test(toks[p + 1].v) && toks[p + 2] && toks[p + 2].t === '(') {
      const field = eat().v; eat(); eat();
      const vals = [];
      while (peek() && peek().t !== ')') { const x = eat(); if (x.t === 'phrase') vals.push(x.v); else if (x.t === 'word') vals.push(...x.v.split(',').filter(Boolean)); }
      if (peek()) eat(); else throw new Error('IN list is missing its closing parenthesis');
      const preds = vals.map(v => comparison(field, '=', v));
      return ev => preds.some(f => f(ev));
    }
    // bare term / phrase -> match against _raw (and any field value)
    const term = (tk.t === 'phrase' || tk.t === 'word') ? eat().v : (eat(), '');
    const re = /\*/.test(term) ? wildcardToRe('*' + term + '*') : null;
    const low = term.toLowerCase();
    return ev => { const hay = str(ev._raw || '').toLowerCase() + ' ' + Object.values(ev).map(str).join(' ').toLowerCase(); return re ? re.test(ev._raw || '') || Object.values(ev).some(v => re.test(str(v))) : hay.includes(low); };
  }
  function comparison(field, op, value) {
    const wild = /\*|\?/.test(value);
    const re = wild ? wildcardToRe(value) : null;
    return ev => {
      // As in Splunk, a field with no value matches nothing: not field=* and not field!=x.
      if (!Object.prototype.hasOwnProperty.call(ev, field) || !present(ev[field])) return false;
      const fv = ev[field];
      if (op === '=' || op === '=~') return re ? re.test(str(fv)) : (isNumeric(fv) && isNumeric(value) ? num(fv) === num(value) : str(fv).toLowerCase() === str(value).toLowerCase());
      if (op === '!=') return !(re ? re.test(str(fv)) : (isNumeric(fv) && isNumeric(value) ? num(fv) === num(value) : str(fv).toLowerCase() === str(value).toLowerCase()));
      if (op === '<') return num(fv) < num(value);
      if (op === '>') return num(fv) > num(value);
      if (op === '<=') return num(fv) <= num(value);
      if (op === '>=') return num(fv) >= num(value);
      return false;
    };
  }
  const pred = parseOr();
  return typeof pred === 'function' ? pred : (() => true);
}

/* ------------------------- eval / where expressions ----------------------- */
function lexExpr(s) {
  const toks = []; let i = 0;
  const two = ['==', '!=', '<=', '>='];
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    // double quotes = string literal, single quotes = field name (as in Splunk eval)
    if (c === '"' || c === "'") { let j = i + 1, v = ''; while (j < s.length && s[j] !== c) v += s[j++]; i = j + 1; toks.push({ t: c === '"' ? 'str' : 'id', v }); continue; }
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(s[i + 1]))) { let j = i, v = ''; while (j < s.length && /[0-9.]/.test(s[j])) v += s[j++]; i = j; toks.push({ t: 'num', v: Number(v) }); continue; }
    const t2 = s.slice(i, i + 2);
    if (two.includes(t2)) { toks.push({ t: 'op', v: t2 }); i += 2; continue; }
    if ('+-*/%.()<>=,'.includes(c)) { toks.push({ t: 'op', v: c }); i++; continue; }
    let j = i, w = '';
    while (j < s.length && /[A-Za-z0-9_]/.test(s[j])) w += s[j++];
    if (j === i) throw new Error('Unexpected character in expression: ' + c);
    i = j;
    const up = w.toUpperCase();
    if (up === 'AND' || up === 'OR' || up === 'NOT') toks.push({ t: 'op', v: up === 'AND' ? '&&' : up === 'OR' ? '||' : '!' });
    else toks.push({ t: 'id', v: w });
  }
  return toks;
}
function parseExpr(s) {
  const toks = lexExpr(s); let p = 0;
  const peek = () => toks[p], eat = () => toks[p++];
  const isOp = v => peek() && peek().t === 'op' && peek().v === v;
  function or() { let l = and(); while (isOp('||')) { eat(); const r = and(); l = { op: '||', l, r }; } return l; }
  function and() { let l = not(); while (isOp('&&')) { eat(); const r = not(); l = { op: '&&', l, r }; } return l; }
  function not() { if (isOp('!')) { eat(); return { op: '!', r: not() }; } return cmp(); }
  function cmp() { let l = add(); while (peek() && peek().t === 'op' && ['==', '!=', '<', '>', '<=', '>=', '='].includes(peek().v)) { const op = eat().v; const r = add(); l = { op: op === '=' ? '==' : op, l, r }; } return l; }
  function add() { let l = mul(); while (peek() && peek().t === 'op' && ['+', '-', '.'].includes(peek().v)) { const op = eat().v; const r = mul(); l = { op, l, r }; } return l; }
  function mul() { let l = unary(); while (peek() && peek().t === 'op' && ['*', '/', '%'].includes(peek().v)) { const op = eat().v; const r = unary(); l = { op, l, r }; } return l; }
  function unary() { if (isOp('-')) { eat(); return { op: 'neg', r: unary() }; } return primary(); }
  function primary() {
    const tk = peek();
    if (!tk) return { lit: null };
    if (tk.t === 'num') { eat(); return { lit: tk.v }; }
    if (tk.t === 'str') { eat(); return { lit: tk.v }; }
    if (isOp('(')) { eat(); const e = or(); if (isOp(')')) eat(); return e; }
    if (tk.t === 'id') {
      const name = eat().v;
      if (isOp('(')) { if (!FUNCTIONS.has(name.toLowerCase())) throw new Error('Unknown function: ' + name + '()'); eat(); const args = []; if (!isOp(')')) { args.push(or()); while (isOp(',')) { eat(); args.push(or()); } } if (isOp(')')) eat(); return { fn: name.toLowerCase(), args }; }
      return { field: name };
    }
    eat(); return { lit: null };
  }
  const tree = or();
  if (p < toks.length) throw new Error('Unexpected "' + toks[p].v + '" in expression: ' + s.trim());
  return tree;
}
const FUNCTIONS = new Set(['lower', 'upper', 'len', 'round', 'abs', 'floor', 'ceil', 'ceiling', 'if', 'case', 'coalesce', 'null', 'tostring', 'tonumber', 'substr', 'isnull', 'isnotnull', 'like', 'match', 'cidrmatch', 'in', 'max', 'min']);
const ipToInt = ip => { const o = str(ip).split('.').map(Number); return o.length === 4 && o.every(n => n >= 0 && n <= 255) ? ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0 : null; };
function cidrMatch(cidr, ip) {
  const [net, bits] = str(cidr).split('/'); const a = ipToInt(net), b = ipToInt(ip);
  if (a == null || b == null) return false;
  const size = 2 ** (32 - Number(bits == null ? 32 : bits));
  return Math.floor(a / size) === Math.floor(b / size);
}
// eval/where string equality is case-sensitive in Splunk (unlike search terms).
const sameValue = (a, b) => (isNumeric(a) && isNumeric(b)) ? num(a) === num(b) : str(a) === str(b);
function evalExpr(ast, row) {
  if (ast == null) return null;
  if ('lit' in ast) return ast.lit;
  if ('field' in ast) return Object.prototype.hasOwnProperty.call(row, ast.field) ? row[ast.field] : null;
  if ('fn' in ast) return callFn(ast.fn, ast.args.map(a => evalExpr(a, row)), row);
  const L = () => evalExpr(ast.l, row), R = () => evalExpr(ast.r, row);
  switch (ast.op) {
    case '||': return truthy(L()) || truthy(R());
    case '&&': return truthy(L()) && truthy(R());
    case '!': return !truthy(R());
    case 'neg': { const r = R(); return r == null ? null : -num(r); }
  }
  // Anything compared or combined with null is null, so `where` drops the row.
  const a = L(), b = R();
  if (a == null || b == null) return null;
  switch (ast.op) {
    case '+': return (isNumeric(a) && isNumeric(b)) ? num(a) + num(b) : str(a) + str(b);
    case '-': return num(a) - num(b);
    case '*': return num(a) * num(b);
    case '/': return num(b) === 0 ? null : num(a) / num(b);
    case '%': return num(b) === 0 ? null : num(a) % num(b);
    case '.': return str(a) + str(b);
    case '==': return sameValue(a, b);
    case '!=': return !sameValue(a, b);
    case '<': return num(a) < num(b);
    case '>': return num(a) > num(b);
    case '<=': return num(a) <= num(b);
    case '>=': return num(a) >= num(b);
  }
  return null;
}
const truthy = v => v === true || (typeof v === 'number' && v !== 0) || (typeof v === 'string' && v !== '' && v !== '0' && v.toLowerCase() !== 'false');
function callFn(name, a, row) {
  switch (name) {
    case 'lower': return str(a[0]).toLowerCase();
    case 'upper': return str(a[0]).toUpperCase();
    case 'len': return str(a[0]).length;
    case 'round': if (a[0] == null) return null; return a[1] != null ? Number(num(a[0]).toFixed(num(a[1]))) : Math.round(num(a[0]));
    case 'abs': return Math.abs(num(a[0]));
    case 'floor': return Math.floor(num(a[0]));
    case 'ceil': case 'ceiling': return Math.ceil(num(a[0]));
    case 'if': return truthy(a[0]) ? a[1] : a[2];
    case 'case': { for (let i = 0; i + 1 < a.length; i += 2) if (truthy(a[i])) return a[i + 1]; return null; }
    case 'null': return null;
    case 'cidrmatch': return cidrMatch(a[0], a[1]);
    case 'in': return a[0] != null && a.slice(1).some(v => v != null && sameValue(a[0], v));
    case 'coalesce': return a.find(x => x != null && x !== '') ?? null;
    case 'tostring': return str(a[0]);
    case 'tonumber': return isNumeric(a[0]) ? num(a[0]) : null;
    case 'substr': return str(a[0]).substr(num(a[1]) - 1, a[2] != null ? num(a[2]) : undefined);
    case 'isnull': return a[0] == null || a[0] === '';
    case 'isnotnull': return !(a[0] == null || a[0] === '');
    case 'like': return wildcardToRe(str(a[1]).replace(/%/g, '*').replace(/_/g, '?')).test(str(a[0]));
    case 'match': { try { return new RegExp(str(a[1])).test(str(a[0])); } catch (e) { return false; } }
    case 'max': return Math.max(...a.map(num));
    case 'min': return Math.min(...a.map(num));
    default: return null;
  }
}

/* --------------------------- pipeline commands ---------------------------- */
// Each aggregate takes the group's NON-NULL values of its field, so count(field)
// counts only rows that have the field — plain `count` counts every row.
const nums = v => v.filter(isNumeric).map(num);
const round2 = n => Math.round(n * 100) / 100;
const AGG = {
  count: v => v.length,
  dc: v => new Set(v.map(str)).size,
  sum: v => nums(v).reduce((s, x) => s + x, 0),
  avg: v => { const n = nums(v); return n.length ? round2(n.reduce((s, x) => s + x, 0) / n.length) : null; },
  stdev: v => { const n = nums(v); if (!n.length) return null; if (n.length === 1) return 0; const m = n.reduce((s, x) => s + x, 0) / n.length; return round2(Math.sqrt(n.reduce((s, x) => s + (x - m) ** 2, 0) / (n.length - 1))); },
  median: v => { const n = nums(v).sort((a, b) => a - b); if (!n.length) return null; const h = n.length >> 1; return n.length % 2 ? n[h] : (n[h - 1] + n[h]) / 2; },
  min: v => { const n = nums(v); return n.length ? n.reduce((a, b) => Math.min(a, b)) : null; },
  max: v => { const n = nums(v); return n.length ? n.reduce((a, b) => Math.max(a, b)) : null; },
  range: v => { const n = nums(v); return n.length ? AGG.max(n) - AGG.min(n) : null; },
  values: v => [...new Set(v.map(str))].sort().join(', '),
  list: v => v.map(str).join(', '),
  first: v => v.length ? v[0] : null,
  last: v => v.length ? v[v.length - 1] : null
};
AGG.distinct_count = AGG.dc; AGG.mean = AGG.avg;

// Parse "<func[(field | eval(expr))] [as name]> ... [by f1,f2]". Shared by stats,
// eventstats and streamstats.
function parseAggs(arg) {
  const toks = []; let i = 0;
  while (i < arg.length) {
    if (/[\s,]/.test(arg[i])) { i++; continue; }
    const w = /^[^\s,()]+/.exec(arg.slice(i));
    if (!w) throw new Error('Could not parse aggregation near: ' + arg.slice(i));
    i += w[0].length;
    const gap = /^\s*\(/.exec(arg.slice(i));
    if (!gap) { toks.push({ w: w[0] }); continue; }
    i += gap[0].length; let depth = 1, q = null, inner = '';
    while (i < arg.length && depth) {
      const c = arg[i++];
      if (q) { if (c === q) q = null; } else if (c === '"' || c === "'") q = c; else if (c === '(') depth++; else if (c === ')' && --depth === 0) break;
      inner += c;
    }
    if (depth) throw new Error('Missing closing parenthesis in ' + w[0] + '(');
    toks.push({ w: w[0], inner: inner.trim() });
  }
  const at = toks.findIndex(t => t.inner == null && /^by$/i.test(t.w));
  const by = at < 0 ? [] : toks.slice(at + 1).map(t => t.w);
  const head = at < 0 ? toks : toks.slice(0, at), specs = [];
  for (let k = 0; k < head.length; k++) {
    const t = head[k], fn = t.w.toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(AGG, fn)) throw new Error('Unknown stats function: ' + t.w);
    if (!t.inner && fn !== 'count') throw new Error(fn + ' needs a field, e.g. ' + fn + '(user)');
    let name = t.inner ? fn + '(' + t.inner + ')' : fn;
    if (head[k + 1] && /^as$/i.test(head[k + 1].w) && head[k + 2]) { name = head[k + 2].w.replace(/^"|"$/g, ''); k += 2; }
    const ev = t.inner && /^eval\s*\((.*)\)$/is.exec(t.inner);
    const ast = ev ? parseExpr(ev[1]) : null;
    const get = !t.inner ? null : !ast ? r => r[t.inner] : fn === 'count' ? r => truthy(evalExpr(ast, r)) ? 1 : null : r => evalExpr(ast, r);
    specs.push({ name, run: rows => AGG[fn](get ? rows.map(get).filter(present) : rows) });
  }
  if (!specs.length) throw new Error('No aggregation given, e.g. stats count by user');
  return { specs, by };
}
// Rows missing any by-field belong to no group (Splunk drops them from stats).
const groupKey = (r, by) => by.every(f => present(r[f])) ? by.map(f => str(r[f])).join('\u0001') : null;
function groupRows(rows, by) {
  const groups = new Map();
  for (const r of rows) { const k = groupKey(r, by); if (k == null) continue; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(r); }
  return groups;
}
const addColumns = (cols, names) => [...cols, ...names.filter(n => !cols.includes(n))];
function cmd_stats(state, arg) {
  const { specs, by } = parseAggs(arg);
  const groups = groupRows(state.rows, by);
  if (!by.length && !groups.size) groups.set('', []);
  const rows = [...groups.values()].map(g => {
    const row = {};
    for (const f of by) row[f] = g[0][f];
    for (const sp of specs) row[sp.name] = sp.run(g);
    return row;
  });
  return { rows, columns: [...by, ...specs.map(s => s.name)] };
}
// Like stats, but keeps every row and adds the group's totals to it.
function cmd_eventstats(state, arg) {
  const { specs, by } = parseAggs(arg);
  const totals = new Map([...groupRows(state.rows, by)].map(([k, g]) => [k, Object.fromEntries(specs.map(s => [s.name, s.run(g)]))]));
  return { rows: state.rows.map(r => ({ ...r, ...(totals.get(groupKey(r, by)) || {}) })), columns: addColumns(state.columns, specs.map(s => s.name)) };
}
// Running totals in row order. Options: window=N, time_window=10m, current=f.
// Sort by _time first: `sort 0 _time`.
function cmd_streamstats(state, arg) {
  const opt = {};
  arg = arg.replace(/\b(window|time_window|current)\s*=\s*(\S+)/gi, (m, k, v) => { opt[k.toLowerCase()] = v; return ' '; });
  const current = !/^(f|false|0)$/i.test(opt.current || 't');
  const win = Number(opt.window) || 0, span = opt.time_window ? parseSpan(opt.time_window) : 0;
  const { specs, by } = parseAggs(arg), seen = new Map();
  const rows = state.rows.map(r => {
    const k = groupKey(r, by); if (k == null) return { ...r };
    if (!seen.has(k)) seen.set(k, []);
    const hist = seen.get(k);
    if (current) hist.push(r);
    while (span && hist.length && Math.abs(num(r._time) - num(hist[0]._time)) > span) hist.shift();
    while (win && hist.length > win) hist.shift();
    const out = { ...r };
    for (const s of specs) out[s.name] = s.run(hist);
    if (!current) hist.push(r);
    return out;
  });
  return { rows, columns: addColumns(state.columns, specs.map(s => s.name)) };
}
function parseSpan(v) {
  const m = /^(\d+(?:\.\d+)?)(s|sec|m|min|h|hr|d|day)?$/i.exec(str(v));
  if (!m || !Number(m[1])) throw new Error('Could not read the time span "' + v + '" (try 30s, 10m, 1h, 1d)');
  return Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[(m[2] || 's')[0].toLowerCase()];
}
// bin _time span=10m [as bucket] — round a number down to the start of its bucket.
function cmd_bin(state, arg) {
  let span = null;
  const rest = arg.replace(/\bspan\s*=\s*(\S+)/i, (m, v) => { span = parseSpan(v); return ' '; }).trim();
  const m = /^(\w+)(?:\s+as\s+(\w+))?$/i.exec(rest);
  if (!span || !m) throw new Error('bin needs a field and a span, e.g. bin _time span=10m');
  const from = m[1], to = m[2] || from;
  return { rows: state.rows.map(r => isNumeric(r[from]) ? { ...r, [to]: Math.floor(num(r[from]) / span) * span } : r), columns: addColumns(state.columns, [to]) };
}
function cmd_where(state, arg) { const ast = parseExpr(arg); return { rows: state.rows.filter(r => truthy(evalExpr(ast, r))), columns: state.columns }; }
function cmd_eval(state, arg) {
  const eq = firstTopLevelEq(arg); if (eq < 0) throw new Error('eval needs name=expression');
  const name = arg.slice(0, eq).trim(), ast = parseExpr(arg.slice(eq + 1));
  const rows = state.rows.map(r => ({ ...r, [name]: evalExpr(ast, r) }));
  const columns = state.columns.includes(name) ? state.columns : [...state.columns, name];
  return { rows, columns };
}
function firstTopLevelEq(s) { for (let i = 0; i < s.length; i++) { const c = s[i]; if (c === '=' && s[i - 1] !== '!' && s[i - 1] !== '<' && s[i - 1] !== '>' && s[i + 1] !== '=') return i; } return -1; }
function cmd_fields(state, arg, keep) {
  let remove = false; arg = arg.trim();
  if (arg[0] === '-') { remove = true; arg = arg.slice(1); } else if (arg[0] === '+') arg = arg.slice(1);
  const list = arg.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  if (remove) return { rows: state.rows, columns: state.columns.filter(c => !list.includes(c)) };
  return { rows: state.rows, columns: list };
}
function cmd_rename(state, arg) {
  const m = arg.match(/^(\w+)\s+as\s+(\w+)$/i); if (!m) return state;
  const [, from, to] = m;
  const rows = state.rows.map(r => { const n = { ...r }; if (from in n) { n[to] = n[from]; delete n[from]; } return n; });
  return { rows, columns: state.columns.map(c => c === from ? to : c) };
}
function cmd_sort(state, arg) {
  let limit = 0; arg = arg.trim();
  const lm = arg.match(/^(\d+)\s+(.+)/); if (lm) { limit = Number(lm[1]); arg = lm[2]; }
  const keys = arg.replace(/([+-])\s+/g, '$1').split(/[\s,]+/).filter(Boolean).map(s => { let dir = 1; if (s[0] === '-') { dir = -1; s = s.slice(1); } else if (s[0] === '+') s = s.slice(1); return { f: s.trim(), dir }; });
  const rows = state.rows.slice().sort((a, b) => {
    for (const k of keys) { const av = a[k.f], bv = b[k.f]; let c; if (isNumeric(av) && isNumeric(bv)) c = num(av) - num(bv); else c = str(av).localeCompare(str(bv)); if (c) return c * k.dir; }
    return 0;
  });
  return { rows: limit ? rows.slice(0, limit) : rows, columns: state.columns };
}
function cmd_topRare(state, arg, rare) {
  let n = 10; arg = arg.trim();
  const nm = arg.match(/^(\d+)\s+(.+)/); if (nm) { n = Number(nm[1]); arg = nm[2]; }
  let by = []; const byM = arg.match(/\bby\b\s+(.+)$/i); if (byM) { by = byM[1].split(',').map(s => s.trim()); arg = arg.slice(0, byM.index).trim(); }
  const field = arg.trim();
  const groups = new Map();
  for (const r of state.rows) { if (!present(r[field]) || by.some(f => !present(r[f]))) continue; const key = [str(r[field]), ...by.map(f => str(r[f]))].join('\u0001'); groups.set(key, (groups.get(key) || 0) + 1); }
  const total = [...groups.values()].reduce((s, n) => s + n, 0) || 1;
  let rows = [...groups].map(([key, count]) => { const parts = key.split('\u0001'); const row = { [field]: parts[0] }; by.forEach((f, i) => row[f] = parts[i + 1]); row.count = count; row.percent = Math.round((count / total) * 1000) / 10; return row; });
  rows.sort((a, b) => rare ? a.count - b.count : b.count - a.count);
  return { rows: rows.slice(0, n), columns: [field, ...by, 'count', 'percent'] };
}
function cmd_dedup(state, arg) {
  const fields = arg.split(/[\s,]+/).map(s => s.trim()).filter(Boolean); const seen = new Set(); const rows = [];
  for (const r of state.rows) { const key = groupKey(r, fields); if (key != null && !seen.has(key)) { seen.add(key); rows.push(r); } }
  return { rows, columns: state.columns };
}

const COMMANDS = {
  search: (s, a) => ({ rows: s.rows.filter(parseSearch(a)), columns: s.columns }),
  stats: cmd_stats, eventstats: cmd_eventstats, streamstats: cmd_streamstats, bin: cmd_bin, bucket: cmd_bin,
  where: cmd_where, eval: cmd_eval,
  table: (s, a) => cmd_fields(s, a, true), fields: (s, a) => cmd_fields(s, a, false),
  rename: cmd_rename, sort: cmd_sort,
  head: (s, a) => ({ rows: s.rows.slice(0, Number(a.trim()) || 10), columns: s.columns }),
  tail: (s, a) => ({ rows: s.rows.slice(-(Number(a.trim()) || 10)), columns: s.columns }),
  top: (s, a) => cmd_topRare(s, a, false), rare: (s, a) => cmd_topRare(s, a, true),
  dedup: cmd_dedup
};

const DEFAULT_COLUMNS = ['_time', 'index', 'host', 'user', 'src_ip', 'dest_ip', 'action', 'signature'];

// Run an SPL query over an array of event objects. Returns { ok, rows, columns,
// type: 'events'|'table', error? }. The first stage is an implicit `search`.
function runSpl(events, query) {
  try {
    const stages = splitTopLevel(String(query || ''), '|').map(s => s.trim());
    while (stages.length && stages[stages.length - 1] === '') stages.pop();   // tolerate a trailing pipe
    if (!stages.length) return { ok: true, rows: events.slice(), columns: DEFAULT_COLUMNS, type: 'events' };
    let first = stages[0];                                                    // may be '' when the query starts with '|'
    if (/^search\s/i.test(first)) first = first.replace(/^search\s/i, '').trim();
    const pred = first ? parseSearch(first) : () => true;
    let state = { rows: events.filter(pred), columns: DEFAULT_COLUMNS, type: 'events' };
    for (let k = 1; k < stages.length; k++) {
      const st = stages[k]; if (!st) continue; const sp = st.search(/\s/);
      const name = (sp < 0 ? st : st.slice(0, sp)).toLowerCase();
      const arg = sp < 0 ? '' : st.slice(sp + 1).trim();
      const fn = Object.prototype.hasOwnProperty.call(COMMANDS, name) ? COMMANDS[name] : null;
      if (!fn) return { ok: false, error: 'Unknown command: ' + name, rows: [], columns: [] };
      const next = fn(state, arg);
      state = { rows: next.rows, columns: next.columns, type: ['stats', 'top', 'rare', 'table', 'rename'].includes(name) ? 'table' : (name === 'fields' ? 'table' : state.type) };
    }
    return { ok: true, rows: state.rows, columns: state.columns, type: state.type };
  } catch (e) {
    return { ok: false, error: e.message, rows: [], columns: [] };
  }
}

module.exports = { runSpl, parseSearch, parseExpr, evalExpr, DEFAULT_COLUMNS };
