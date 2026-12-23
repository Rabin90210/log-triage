'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { detect, alertsToCsv, findBursts } = require('../src/detections.js');
const { parseLog } = require('../src/parsers.js');

const NOON = Date.UTC(2026, 0, 4, 12);
const MIN = 60000;
const ssh = (kind, minute, user = 'alice', ip = '203.0.113.9') => ({ source: 'ssh', kind, time: NOON + minute * MIN, user, ip });
const web = (urlPath, status, second = 0) => ({ source: 'web', kind: 'request', time: NOON + second * 1000, ip: '198.51.100.4', path: urlPath, status, agent: '' });
const fails = (n, gap = 1) => Array.from({ length: n }, (_, i) => ssh('login_failed', i * gap));
const rules = (events, cfg) => detect(events, cfg).map((a) => a.rule);

test('brute force fires at the threshold and not below it', () => {
  assert.deepEqual(rules(fails(4)), []);
  assert.deepEqual(rules(fails(5)), ['SSH brute force']);
});

test('slow failures spread over hours do not count as brute force', () => {
  assert.deepEqual(rules(fails(10, 30)), []);
});

test('one long attack gives one alert with all the evidence', () => {
  const alerts = detect(fails(40));
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].evidence.length, 40);
  assert.equal(alerts[0].severity, 'high');
});

test('two separate attacks give two bursts', () => {
  const later = fails(5).map((e) => ({ ...e, time: e.time + 300 * MIN }));
  assert.equal(findBursts([...fails(5), ...later], 10 * MIN, 5).length, 2);
});

test('a login after repeated failures is critical', () => {
  const [first] = detect([...fails(6), ssh('login_ok', 7)]);
  assert.equal(first.severity, 'critical');
  assert.equal(first.rule, 'Login succeeded after repeated failures');
});

test('a single typo before a login is not an alert', () => {
  assert.deepEqual(rules([ssh('login_failed', 0), ssh('login_ok', 1)]), []);
});

test('a login from a different address is not blamed on the attacker', () => {
  assert.deepEqual(rules([...fails(6), ssh('login_ok', 7, 'alice', '10.0.0.5')]), ['SSH brute force']);
});

test('many usernames from one address is spraying, not brute force', () => {
  const events = ['a', 'b', 'c', 'd', 'e'].map((u, i) => ssh('login_failed', i, u));
  assert.deepEqual(rules(events), ['Password spraying']);
});

test('night logins respect the configured hours', () => {
  const e = ssh('login_ok', 11 * 60); // 23:00
  assert.deepEqual(rules([e]), ['Login outside working hours']);
  assert.deepEqual(rules([e], { nightStart: 0, nightEnd: 5 }), []);
});

test('finds encoded web attacks and rates them by response', () => {
  assert.equal(detect([web('/f?x=%252e%252e%252fetc%252fpasswd', 403)])[0].severity, 'medium');
  assert.equal(detect([web('/p?id=1%20UNION%20SELECT%20a', 200)])[0].severity, 'high');
});

test('ordinary requests do not look like attacks', () => {
  assert.deepEqual(rules([web('/shop/union-square?select=all', 200), web("/search?q=it's+fine", 200), web('/bad%zz', 200)]), []);
});

test('scanning needs many different missing pages', () => {
  const many = Array.from({ length: 15 }, (_, i) => web(`/x${i}`, 404, i));
  assert.deepEqual(rules(many), ['Web content scanning']);
  assert.deepEqual(rules(many.map((e) => ({ ...e, path: '/favicon.ico' }))), []);
});

test('CSV export neutralises spreadsheet formulas and quotes', () => {
  const csv = alertsToCsv([{ severity: 'low', rule: '=cmd()', technique: ['T1'], ip: 'a"b', first: 0, last: 0, evidence: [], summary: '', advice: '' }]);
  assert.match(csv, /"'=cmd\(\)"/);
  assert.match(csv, /"a""b"/);
});

test('the sample logs trigger every rule', () => {
  const events = ['auth.log', 'access.log'].flatMap((f) => {
    const r = parseLog(fs.readFileSync(path.join(__dirname, '../samples', f), 'utf8'), { file: f });
    assert.equal(r.skipped, 0);
    return r.events;
  });
  assert.equal(new Set(rules(events)).size, 7);
});

test('root attempts are low, and a root login is high', () => {
  const failed = detect([ssh('login_failed', 0, 'root')]);
  assert.deepEqual(failed.map((a) => [a.rule, a.severity]), [['Root login attempt', 'low']]);
  const worked = detect([ssh('login_failed', 0, 'root'), ssh('login_ok', 1, 'root')]);
  assert.deepEqual(worked.map((a) => [a.rule, a.severity]), [['Direct root login', 'high']]);
});

test('names that only contain "root" are not root', () => {
  assert.deepEqual(rules([ssh('login_failed', 0, 'groot'), ssh('login_ok', 1, 'rooter')]), []);
});

test('the test files give the alerts the README promises', () => {
  const run = (f) => rules(parseLog(fs.readFileSync(path.join(__dirname, '../samples', f), 'utf8')).events).sort();
  assert.deepEqual(run('test-quiet-day.log'), []);
  assert.deepEqual(run('test-root-login.log'), ['Direct root login', 'Login succeeded after repeated failures', 'SSH brute force']);
  assert.deepEqual(run('test-web-attack.log'), ['Web attack attempt', 'Web attack attempt']);
});
