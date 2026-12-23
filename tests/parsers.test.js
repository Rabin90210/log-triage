'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { parseLog } = require('../src/parsers.js');

const now = Date.UTC(2026, 0, 5);
const one = (line) => parseLog(line, { now }).events[0];

test('reads a failed SSH login in classic syslog format', () => {
  const e = one('Jan  4 02:14:07 web01 sshd[811]: Failed password for invalid user admin from 203.0.113.9 port 4022 ssh2');
  assert.equal(e.kind, 'login_failed');
  assert.equal(e.user, 'admin');
  assert.equal(e.unknownUser, true);
  assert.equal(e.ip, '203.0.113.9');
  assert.equal(e.time, Date.UTC(2026, 0, 4, 2, 14, 7));
});

test('puts a December line read in January in the previous year', () => {
  const e = one('Dec 30 10:00:00 web01 sshd[1]: Accepted publickey for priya from 10.0.0.2 port 50000 ssh2: ED25519 SHA256:abc');
  assert.equal(e.kind, 'login_ok');
  assert.equal(new Date(e.time).getUTCFullYear(), 2025);
});

test('reads ISO timestamps and IPv6 addresses', () => {
  const e = one('2026-01-04T02:14:07.123456+11:00 web01 sshd-session[9]: Failed password for root from 2001:db8::7 port 22 ssh2');
  assert.equal(e.ip, '2001:db8::7');
  assert.equal(e.time, Date.UTC(2026, 0, 4, 2, 14, 7));
});

test('is not fooled by an address hidden inside the username', () => {
  const e = one('Jan  4 02:14:07 web01 sshd[1]: Failed password for invalid user x from 10.0.0.1 port 1 ssh2 from 203.0.113.9 port 4022 ssh2');
  assert.equal(e.ip, '203.0.113.9');
});

test('expands repeated messages', () => {
  const { events } = parseLog('Jan  4 02:14:07 web01 sshd[1]: message repeated 3 times: [ Failed password for root from 203.0.113.9 port 22 ssh2]', { now });
  assert.equal(events.length, 3);
});

test('reads web access logs, including escaped quotes', () => {
  const e = one('192.0.2.1 - - [04/Jan/2026:10:00:01 +1100] "GET /a?q=\\"x\\" HTTP/1.1" 404 12 "-" "curl/8.0"');
  assert.equal(e.path, '/a?q=\\"x\\"');
  assert.equal(e.status, 404);
  assert.equal(e.agent, 'curl/8.0');
});

test('counts lines it cannot read instead of failing', () => {
  const r = parseLog('hello\n\nFoo 99 99:99:99 x sshd[1]: hi\n', { now });
  assert.deepEqual([r.events.length, r.lines, r.skipped], [0, 2, 2]);
});
