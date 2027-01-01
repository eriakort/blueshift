#!/usr/bin/env node
// BlueShift — detection lab tests. Each example rule must be perfect on many
// datasets (so every exercise is solvable), and each naive starter must not be.
const path = require('path');
const { SCENARIOS, generateLab, scoreRule } = require(path.join('..', 'src', 'lab'));

let passed = 0, failed = 0;
const assert = (c, m) => { if (!c) throw new Error(m); };
function test(name, fn) { try { fn(); passed++; console.log('  ✓ ' + name); } catch (e) { failed++; console.error('  ✗ ' + name + '\n      ' + e.message); } }

for (const sc of SCENARIOS) {
  test(sc.id + ': example rule passes on many datasets, starter does not', () => {
    for (let seed = 1; seed <= 15; seed++) {
      const r = scoreRule(sc.id, sc.reference, seed);
      assert(r.ok && r.passed, `seed ${seed}: ` + JSON.stringify(r.ok ? [r.caught, r.missed, r.falseAlarms, r.shown] : r.error));
    }
    assert(!scoreRule(sc.id, sc.starter, 1).passed, 'the starter rule should need work');
  });
  test(sc.id + ': data is reproducible, unlabelled and has lookalikes', () => {
    const a = generateLab(sc.id, 4);
    assert(JSON.stringify(a) === JSON.stringify(generateLab(sc.id, 4)), 'same seed, same data');
    assert(Object.keys(a.bad).length > 0 && Object.keys(a.ok).length > 0, 'needs attacks and lookalikes');
    assert(!Object.keys(a.bad).some(k => k in a.ok), 'nothing can be both');
    assert(a.events.every(e => !('signature' in e) && !('alert_id' in e) && !('severity' in e)), 'no label may leak');
  });
}
test('a rule that hard-codes what it saw fails on unseen data', () => {
  const list = Object.keys(generateLab('brute-force', 1).bad).join(',');
  const r = scoreRule('brute-force', `src IN (${list}) | stats count by src`, 1);
  assert(r.shown.missed.length === 0 && r.shown.falseAlarms.length === 0 && !r.passed, 'should only work on the visible data');
});
test('fixed buckets miss the attack that straddles a boundary', () => {
  const r = scoreRule('brute-force', 'index=wineventlog | bin _time span=10m | stats count(eval(EventCode=4625)) as f count(eval(EventCode=4624)) as s by _time src user | where f>=10 AND s>0', 1);
  assert(r.caught > 0 && r.missed > 0, 'expected partial detection: ' + JSON.stringify([r.caught, r.missed]));
});
test('results without the scored column, and bad queries, are explained', () => {
  assert(/"src" column/.test(scoreRule('brute-force', 'index=wineventlog | stats count by user').error), 'missing column');
  assert(!scoreRule('brute-force', '| frobnicate').ok, 'bad query');
  const none = scoreRule('brute-force', 'index=nothing'); assert(none.ok && none.caught === 0 && none.precision === null, 'no results is a valid score');
});

console.log(`\n${passed} passed, ${failed} failed, ${passed + failed} total.`);
if (failed) process.exit(1);
