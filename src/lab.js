// BlueShift — detection lab. Each scenario generates UNLABELLED logs in which an
// attack is hidden among lookalikes; the learner writes an SPL rule and it is
// scored on what it caught, what it missed and what it flagged wrongly.
// Pure and deterministic. A rule is also scored on datasets the learner has not
// seen, so a rule that hard-codes an IP or is tuned to one dataset fails.
const { makeRng } = require('./rng');
const { runSpl } = require('./spl');
const C = require('./catalog');

const HOUR = 3600, SHIFT = 8 * HOUR, START = C.NOW - SHIFT;
const UNSEEN = 5;                                     // extra datasets used for scoring

// Collects events and writes a key=value _raw line for each.
function recorder(base) {
  const events = [];
  const add = (t, fields) => {
    const e = { _time: Math.round(t), ...base, ...fields };
    e._raw = Object.entries(e).filter(([k]) => k !== '_time').map(([k, v]) => `${k}=${/\s/.test(v) ? '"' + v + '"' : v}`).join(' ');
    events.push(e);
  };
  return { events, add };
}
const people = (rng, n) => { const s = new Set(); while (s.size < n) s.add(`${rng.pick(C.FIRST)}.${rng.pick(C.LAST)}`); return [...s]; };
// Documentation address ranges (RFC 5737), so no real host is ever named.
const outsideIps = (rng, n) => rng.sample(Array.from({ length: 200 }, (_, i) => i + 20), n).map(x => `${rng.pick(['203.0.113', '198.51.100'])}.${x}`);
const deskIp = i => `10.20.1.${10 + i}`;

const SCENARIOS = [
  {
    id: 'brute-force', level: 1, title: 'Brute force that worked', technique: 'T1110 Brute Force', entity: 'src',
    brief: 'Find each source address that failed to log on to an account many times and then got in to that same account within about 10 minutes.',
    fields: [['index', 'wineventlog'], ['EventCode', '4624 = success, 4625 = failure'], ['user', 'account being logged on to'], ['src', 'source address'], ['host', 'server']],
    starter: 'index=wineventlog EventCode=4625\n| stats count as failures by src user\n| sort -failures',
    hints: [
      'Look at the noisiest sources first. Some fail all day and never succeed. Which condition would leave them out?',
      'Fixed buckets from bin can cut one attack in half. streamstats with time_window looks back from each event instead.',
      'Sort oldest first, mark failures with eval, keep a 10-minute running count by src and user, then keep only the successes with a high count.'
    ],
    reference: 'index=wineventlog EventCode IN (4624,4625)\n| eval fail=if(EventCode=4625,1,null())\n| sort 0 _time\n| streamstats time_window=10m count(fail) as failures by src user\n| where EventCode=4624 AND failures>=10\n| table _time src user failures',
    splunk: 'Field names match the Splunk Add-on for Microsoft Windows as far as I know; check src and user on a raw event first. Attackers who go slower than your window are missed by design.',
    generate(rng) {
      const { events, add } = recorder({ index: 'wineventlog', sourcetype: 'XmlWinEventLog' }), bad = {}, ok = {};
      const logon = (t, good, user, src, type = 3) => add(t, { EventCode: good ? 4624 : 4625, user, src, host: 'SRV-' + rng.int(1, 6), Logon_Type: type });
      const users = people(rng, 40);
      users.forEach((u, i) => {
        for (let k = rng.int(3, 7); k--;) {
          const t = START + rng.int(300, SHIFT - 60);
          if (rng.chance(0.3)) { const f = rng.int(1, 4); for (let j = f; j; j--) logon(t - j * 12, false, u, deskIp(i)); ok[deskIp(i)] = 'a person who mistyped a password a few times'; }
          logon(t, true, u, deskIp(i));
        }
      });
      for (let t = START + 30; t < C.NOW; t += 120) logon(t, false, 'svc_backup', '10.20.9.5');
      ok['10.20.9.5'] = 'a backup job retrying an expired password; it never gets in';
      const fix = START + rng.int(1, 3) * HOUR;
      for (let i = 0; i < 25; i++) logon(fix + i * 10, false, 'svc_report', '10.20.9.6');
      logon(fix + 90 * 60, true, 'svc_report', '10.20.9.6');
      ok['10.20.9.6'] = 'a service account whose password was corrected 90 minutes later';
      users.slice(0, 14).forEach((u, i) => { const t = START + 5 * HOUR + i * 35; logon(t, false, u, '10.20.8.5', 10); logon(t + 10, false, u, '10.20.8.5', 10); logon(t + 25, true, u, '10.20.8.5', 10); });
      ok['10.20.8.5'] = 'a shared jump host where many people each mistype once or twice';
      const srcs = [...outsideIps(rng, 2), `10.20.7.${rng.int(20, 200)}`];
      srcs.forEach((src, n) => {
        const u = rng.pick(users), fails = n ? rng.int(14, 30) : rng.int(12, 16), gap = n ? 14 : 20;
        // The first attack always straddles a 10-minute clock boundary.
        const mid = n ? START + rng.int(HOUR, SHIFT - HOUR) : Math.floor((START + rng.int(HOUR, SHIFT - HOUR)) / 600) * 600;
        for (let i = 0; i < fails; i++) logon(mid + (i - fails / 2) * gap, false, u, src);
        logon(mid + (fails / 2) * gap + 5, true, u, src);
        bad[src] = `${fails} failures for ${u}, then a successful logon`;
      });
      return { events, bad, ok };
    }
  },
  {
    id: 'password-spray', level: 1, title: 'Password spraying', technique: 'T1110.003 Password Spraying', entity: 'src',
    brief: 'Find each source address that tried a password against many different accounts in a short time. Each account sees only one or two failures, so per-user thresholds stay quiet.',
    fields: [['index', 'wineventlog'], ['EventCode', '4624 = success, 4625 = failure'], ['user', 'account being logged on to'], ['src', 'source address'], ['host', 'server']],
    starter: 'index=wineventlog EventCode=4625\n| stats count by user\n| sort -count',
    hints: [
      'Counting failures per user hides this attack. What could you count per source instead?',
      'dc(user) counts different users. Over the whole day, a shared VPN address also reaches a high number.',
      'Add a time bucket: bin _time span=30m, then dc(user) by _time and src.'
    ],
    reference: 'index=wineventlog EventCode=4625\n| bin _time span=30m\n| stats dc(user) as users count by _time src\n| where users>=8\n| sort -users',
    splunk: 'Set the threshold from your own baseline: NAT gateways, VPN pools and jump hosts put many users behind one address.',
    generate(rng) {
      const { events, add } = recorder({ index: 'wineventlog', sourcetype: 'XmlWinEventLog' }), bad = {}, ok = {};
      const logon = (t, good, user, src) => add(t, { EventCode: good ? 4624 : 4625, user, src, host: 'SRV-' + rng.int(1, 6), Logon_Type: 3 });
      const users = people(rng, 60);
      users.forEach((u, i) => { for (let k = rng.int(2, 5); k--;) { const t = START + rng.int(300, SHIFT - 60); if (rng.chance(0.25)) { logon(t - 15, false, u, deskIp(i)); ok[deskIp(i)] = 'one person mistyping their own password'; } logon(t, true, u, deskIp(i)); } });
      for (let t = START + 30; t < C.NOW; t += 90) logon(t, false, 'svc_backup', '10.20.9.5');
      ok['10.20.9.5'] = 'a backup job retrying one expired password';
      rng.sample(users, 15).forEach((u, i) => { const t = START + 600 + i * 1900; logon(t, false, u, '10.20.8.9'); logon(t + 20, true, u, '10.20.8.9'); });
      ok['10.20.8.9'] = 'the VPN gateway: 15 people with a typo each, spread over the day';
      rng.sample(users, 5).forEach((u, i) => { const t = START + 2 * HOUR + i * 200; logon(t, false, u, '10.20.8.5'); logon(t + 15, true, u, '10.20.8.5'); });
      ok['10.20.8.5'] = 'a shared jump host with five people mistyping after a break';
      outsideIps(rng, rng.int(1, 2)).forEach(src => {
        const targets = rng.sample(users, rng.int(20, 35)), t0 = START + rng.int(HOUR, SHIFT - HOUR), gap = rng.int(15, 30);
        targets.forEach((u, i) => logon(t0 + i * gap, false, u, src));
        if (rng.chance(0.5)) logon(t0 + targets.length * gap, true, rng.pick(targets), src);
        bad[src] = `${targets.length} different accounts tried, one failure each`;
      });
      return { events, bad, ok };
    }
  },
  {
    id: 'office-powershell', level: 2, title: 'Office document starts PowerShell', technique: 'T1059.001 PowerShell', entity: 'host',
    brief: 'Find each host where a Microsoft Office program started PowerShell. This often means a malicious document ran code.',
    fields: [['index', 'sysmon'], ['EventCode', '1 = process created'], ['host', 'computer'], ['user', 'account'], ['Image', 'the new process'], ['ParentImage', 'the process that started it'], ['CommandLine', 'full command']],
    starter: 'index=sysmon EventCode=1 CommandLine="*-enc*"\n| table _time host user ParentImage CommandLine',
    hints: [
      'The starter finds encoded commands. Compare ParentImage across the results: are they all suspicious?',
      'PowerShell accepts shortened switches such as -e, so matching on -enc also misses some. Which field is harder for the attacker to vary?',
      'Match Image="*powershell.exe" and ParentImage against a list of Office programs with IN (...).'
    ],
    reference: 'index=sysmon EventCode=1 Image="*powershell.exe" ParentImage IN ("*winword.exe","*excel.exe","*outlook.exe")\n| table _time host user ParentImage CommandLine',
    splunk: 'These are Sysmon Event ID 1 field names. Other ways in remain: pwsh.exe, cmd.exe in between, or other Office programs.',
    generate(rng) {
      const { events, add } = recorder({ index: 'sysmon', sourcetype: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational', EventCode: 1 }), bad = {}, ok = {};
      const PS = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', OFFICE = 'C:\\Program Files\\Microsoft Office\\root\\Office16\\';
      const hosts = rng.shuffle(Array.from({ length: 40 }, (_, i) => 'WS-' + String(i + 1).padStart(2, '0'))), users = people(rng, 40);
      const blob = () => Array.from({ length: 24 }, () => rng.pick('ABCDEFGHJKLMNPQRSTUVWXYZ23456789'.split(''))).join('') + '...';
      const run = (i, Image, ParentImage, CommandLine, t = START + rng.int(60, SHIFT - 60)) => add(t, { host: hosts[i], user: users[i], Image, ParentImage, CommandLine });
      for (let i = 0; i < 40; i++) for (let k = rng.int(4, 9); k--;) { const app = rng.pick(['chrome.exe', 'Teams.exe', 'notepad.exe', 'WINWORD.EXE', 'EXCEL.EXE']); run(i, 'C:\\Program Files\\' + app, 'C:\\Windows\\explorer.exe', app); }
      for (let i = 0; i < 8; i++) { run(i, PS, 'C:\\Windows\\CCM\\CcmExec.exe', 'powershell.exe -NoProfile -EncodedCommand ' + blob()); ok[hosts[i]] = 'ConfigMgr deploying software with an encoded command'; }
      for (let i = 8; i < 12; i++) { run(i, PS, 'C:\\Windows\\explorer.exe', 'powershell.exe -File C:\\Scripts\\inventory.ps1'); ok[hosts[i]] = 'an administrator running a script by hand'; }
      for (let i = 12; i < 15; i++) { run(i, PS, 'C:\\Program Files\\Microsoft VS Code\\Code.exe', 'powershell.exe -enc ' + blob()); ok[hosts[i]] = 'a developer\'s code editor starting a terminal'; }
      for (let i = 15; i < 21; i++) { run(i, 'C:\\Windows\\splwow64.exe', OFFICE + 'WINWORD.EXE', 'splwow64.exe 8192'); ok[hosts[i]] = 'Word starting its normal printing helper'; }
      const n = rng.int(2, 3);
      for (let k = 0; k < n; k++) {
        const i = 25 + k, app = ['WINWORD.EXE', 'EXCEL.EXE', 'OUTLOOK.EXE'][(k + rng.int(0, 2)) % 3];
        run(i, PS, OFFICE + app, `powershell.exe -nop -w hidden ${k ? '-enc' : '-e'} ${blob()}`);
        bad[hosts[i]] = `${app} started a hidden PowerShell window`;
      }
      return { events, bad, ok };
    }
  },
  {
    id: 'new-admin', level: 2, title: 'New account made administrator', technique: 'T1136.001 Local Account', entity: 'user',
    brief: 'Find each account that was created and then added to the Administrators group within 10 minutes. Real administrators usually follow a slower, ticketed process.',
    fields: [['index', 'wineventlog'], ['EventCode', '4720 = account created, 4732 = added to a local group'], ['user', 'the account created or added'], ['src_user', 'who did it'], ['Group_Name', 'group, on 4732 only'], ['host', 'computer']],
    starter: 'index=wineventlog EventCode=4720\n| table _time user src_user host',
    hints: [
      'One event is not enough. You need both 4720 and 4732 for the same user.',
      'dc(EventCode) by user shows who has both. New starters are also added to ordinary groups, so filter on Group_Name.',
      'range(_time) gives the seconds between first and last event. Use it to exclude slow, approved promotions.'
    ],
    reference: 'index=wineventlog (EventCode=4720 OR (EventCode=4732 Group_Name="Administrators"))\n| stats dc(EventCode) as steps range(_time) as seconds values(src_user) as created_by by user host\n| where steps=2 AND seconds<=600',
    splunk: 'Real 4732 events often identify the member by SID rather than name, so you may need a lookup to join the two. Domain groups use other event codes, such as 4728.',
    generate(rng) {
      const { events, add } = recorder({ index: 'wineventlog', sourcetype: 'XmlWinEventLog' }), bad = {}, ok = {};
      const names = people(rng, 30), admins = ['it.admin1', 'it.admin2'];
      const made = (t, user, by, host) => add(t, { EventCode: 4720, user, src_user: by, host });
      const joined = (t, user, by, host, Group_Name) => add(t, { EventCode: 4732, user, src_user: by, host, Group_Name });
      const at = () => START + rng.int(600, 2 * HOUR), host = () => 'SRV-' + rng.int(1, 6);
      names.slice(0, 8).forEach(u => { const t = at(), h = host(); made(t, u, 'svc_onboarding', h); joined(t + 20, u, 'svc_onboarding', h, 'Remote Desktop Users'); ok[u] = 'a new starter given ordinary remote access'; });
      names.slice(8, 13).forEach(u => { made(at(), u, rng.pick(admins), host()); ok[u] = 'a new account with no extra rights'; });
      names.slice(13, 17).forEach(u => { joined(at(), u, rng.pick(admins), host(), 'Administrators'); ok[u] = 'an existing account promoted; not newly created'; });
      names.slice(17, 20).forEach(u => { const t = at(), h = host(); made(t, u, admins[0], h); joined(t + rng.int(2, 5) * HOUR, u, admins[1], h, 'Administrators'); ok[u] = 'a new IT hire promoted hours later after approval'; });
      rng.sample(['svc_update', 'helpdesk2', 'sysmaint', 'backup_adm'], rng.int(1, 2)).forEach(u => {
        const t = START + rng.int(3 * HOUR, SHIFT - HOUR), h = host(), by = names[20 + rng.int(0, 5)], wait = rng.int(15, 400);
        made(t, u, by, h); joined(t + wait, u, by, h, 'Administrators'); bad[u] = `created by ${by} and made administrator ${wait} seconds later`;
      });
      return { events, bad, ok };
    }
  },
  {
    id: 'beaconing', level: 3, title: 'Beaconing to a command server', technique: 'T1071.001 Web Protocols', entity: 'dest',
    brief: 'Find each destination that one computer contacts again and again at near-regular intervals. Software updaters also do this, but from every computer.',
    fields: [['index', 'proxy'], ['src', 'computer address'], ['dest', 'website contacted'], ['bytes_out', 'bytes sent'], ['action', 'allowed']],
    starter: 'index=proxy\n| stats count dc(src) as hosts by dest\n| sort -count',
    hints: [
      'Count alone finds popular sites. Regular timing is the clue, so you need the gap between requests.',
      'streamstats window=1 current=f last(_time) as prev by src dest gives the previous request. Subtract to get the gap.',
      'Compare stdev(gap) with avg(gap): a low ratio means regular. Then use eventstats dc(src) by dest to drop sites that everyone contacts.'
    ],
    reference: 'index=proxy\n| eventstats dc(src) as hosts by dest\n| sort 0 _time\n| streamstats window=1 current=f last(_time) as prev by src dest\n| eval gap=_time-prev\n| stats count avg(gap) as avg_gap stdev(gap) as jitter max(hosts) as hosts by src dest\n| where hosts<=2 AND count>=20 AND jitter/avg_gap<0.3',
    splunk: 'This is heavy on real proxy volumes: limit the time range or use a summary. Monitoring agents installed on one machine also look like this and need an allow list.',
    generate(rng) {
      const { events, add } = recorder({ index: 'proxy', sourcetype: 'proxy' }), bad = {}, ok = {};
      const hit = (t, src, dest, lo = 300, hi = 9000) => { if (t >= START && t < C.NOW) add(t, { src, dest, bytes_out: rng.int(lo, hi), action: 'allowed' }); };
      const sites = ['news', 'mail', 'docs', 'maps', 'shop', 'wiki', 'forum', 'travel', 'bank', 'weather', 'recipes', 'sports'].map(x => `www.${x}.example`);
      for (let i = 0; i < 22; i++) {
        for (let k = rng.int(25, 45); k--;) hit(START + rng.int(0, SHIFT - 1), deskIp(i), rng.pick(sites));
        for (let t = START + rng.int(0, 600); t < C.NOW; t += 600 + rng.int(-5, 5)) hit(t, deskIp(i), 'updates.vendor.example', 400, 450);
      }
      ok['updates.vendor.example'] = 'the software updater, contacted by every computer';
      sites.forEach(s => { ok[s] = 'ordinary browsing with irregular timing'; });
      for (let b = 0; b < 12; b++) { const t = START + rng.int(0, SHIFT - 900); for (let k = 0; k < 10; k++) hit(t + rng.int(0, 600), deskIp(3), 'video.stream.example', 300, 900); }
      ok['video.stream.example'] = 'one person watching videos: frequent, but in bursts';
      for (let t = START + 900; t < C.NOW; t += HOUR) hit(t, deskIp(5), 'backup.partner.example', 50000, 90000);
      ok['backup.partner.example'] = 'an hourly backup: regular, but only eight requests';
      rng.sample(['cdn-sync.example', 'static-edge.example', 'img-relay.example', 'api-metrics.example'], rng.int(1, 2)).forEach((dest, n) => {
        const every = rng.int(60, 180), src = deskIp(rng.int(8, 21)), wobble = Math.round(every * 0.15);
        for (let t = START + rng.int(HOUR, 3 * HOUR); t < C.NOW; t += every + rng.int(-wobble, wobble)) hit(t, src, dest, 200, 260);
        bad[dest] = `${src} called it about every ${every} seconds for hours`;
      });
      return { events, bad, ok };
    }
  }
];

const getScenario = id => { const s = SCENARIOS.find(x => x.id === id); if (!s) throw new Error('no such scenario: ' + id); return s; };
function generateLab(id, seed = 1) {
  const d = getScenario(id).generate(makeRng(seed * 7919 + 17));
  d.events.sort((a, b) => b._time - a._time);
  return { id, seed, ...d };
}

// Score a rule on the visible dataset plus UNSEEN others. Every distinct value of
// the scenario's entity field in the results counts as one alert.
function scoreRule(id, query, seed = 1) {
  const sc = getScenario(id), sets = [];
  for (let k = 0; k <= UNSEEN; k++) {
    const d = generateLab(id, k ? seed + 100000 * k : seed), r = runSpl(d.events, query);
    if (!r.ok) return { ok: false, error: r.error };
    const visible = r.columns.includes(sc.entity) || r.type === 'events';
    if (r.rows.length && !visible) return { ok: false, error: `Your results need a "${sc.entity}" column, so the lab can tell what you flagged.` };
    const flagged = [...new Set(r.rows.map(x => x[sc.entity]).filter(v => v != null && v !== '').map(String))];
    const has = (o, v) => Object.prototype.hasOwnProperty.call(o, v);
    sets.push({
      caught: flagged.filter(v => has(d.bad, v)).map(v => ({ value: v, why: d.bad[v] })),
      missed: Object.keys(d.bad).filter(v => !flagged.includes(v)).map(v => ({ value: v, why: d.bad[v] })),
      falseAlarms: flagged.filter(v => !has(d.bad, v)).map(v => ({ value: v, why: d.ok[v] || 'normal activity' }))
    });
  }
  const total = key => sets.reduce((s, x) => s + x[key].length, 0);
  const caught = total('caught'), missed = total('missed'), falseAlarms = total('falseAlarms');
  return {
    ok: true, entity: sc.entity, shown: sets[0], caught, missed, falseAlarms, datasets: sets.length,
    recall: Math.round(100 * caught / (caught + missed)),
    precision: caught + falseAlarms ? Math.round(100 * caught / (caught + falseAlarms)) : null,
    passed: missed === 0 && falseAlarms === 0
  };
}

module.exports = { SCENARIOS, UNSEEN, getScenario, generateLab, scoreRule };
