/*
 * Turns raw log text into a list of events with one common shape.
 * Works in the browser (window.LogTriage) and in Node (require).
 *
 * Times are the wall-clock time written in the log. The offset in web logs is
 * ignored on purpose, so "02:14" in the file is "02:14" on screen.
 */
(function (root) {
  'use strict';

  const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
  const DAY = 24 * 60 * 60 * 1000;

  const SYSLOG = /^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) sshd(?:-session)?(?:\[\d+\])?: (.*)$/;
  const ISOLOG = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\S* (\S+) sshd(?:-session)?(?:\[\d+\])?: (.*)$/;

  // The username is chosen by the attacker, so it may contain text such as
  // "x from 10.0.0.1 port 1". The greedy (.*) and the $ anchor make sure the
  // address comes from the END of the line, which sshd writes itself.
  const SSH_FAIL = /^Failed (\S+) for (invalid user )?(.*) from (\S+) port \d+(?: ssh2)?$/;
  const SSH_OK = /^Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$/;
  const REPEATED = /^message repeated (\d+) times: \[ (.*)\]$/;

  const WEB = /^(\S+) \S+ (.+?) \[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) [+-]\d{4}\] "((?:[^"\\]|\\.)*)" (\d{3}) (?:\d+|-)(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?/;

  const MAX_REPEAT = 1000; // stops one crafted line from creating millions of events

  function parseSsh(line, now) {
    let time, host, message;
    let m = SYSLOG.exec(line);
    if (m) {
      if (!(m[1] in MONTHS)) return null;
      // Classic syslog has no year. Use this year unless that is in the future.
      const at = (year) => Date.UTC(year, MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5]);
      const year = new Date(now).getUTCFullYear();
      time = at(year) > now + DAY ? at(year - 1) : at(year);
      host = m[6];
      message = m[7];
    } else {
      m = ISOLOG.exec(line);
      if (!m) return null;
      time = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
      host = m[7];
      message = m[8];
    }

    let count = 1;
    const rep = REPEATED.exec(message);
    if (rep) {
      count = Math.min(+rep[1], MAX_REPEAT);
      message = rep[2];
    }

    const fail = SSH_FAIL.exec(message);
    if (fail) {
      return { event: { source: 'ssh', kind: 'login_failed', time, host, method: fail[1], unknownUser: Boolean(fail[2]), user: fail[3], ip: fail[4] }, count };
    }
    const ok = SSH_OK.exec(message);
    if (ok) {
      return { event: { source: 'ssh', kind: 'login_ok', time, host, method: ok[1], user: ok[2], ip: ok[3] }, count };
    }
    return { event: null, count: 0 }; // valid sshd line, but not a login result
  }

  function parseWeb(line) {
    const m = WEB.exec(line);
    if (!m || !(m[4] in MONTHS)) return null;
    const request = m[9].split(' ');
    return {
      event: {
        source: 'web',
        kind: 'request',
        time: Date.UTC(+m[5], MONTHS[m[4]], +m[3], +m[6], +m[7], +m[8]),
        ip: m[1],
        user: m[2] === '-' ? '' : m[2],
        method: request[0] || '',
        path: request.length > 1 ? request.slice(1, request.length > 2 ? -1 : undefined).join(' ') : '',
        status: +m[10],
        agent: m[11] || '',
      },
      count: 1,
    };
  }

  function parseLog(text, options) {
    const now = (options && options.now) || Date.now();
    const file = (options && options.file) || 'log';
    const events = [];
    let lines = 0;
    let skipped = 0;
    text.split(/\r?\n/).forEach((raw, index) => {
      if (!raw.trim()) return;
      lines += 1;
      const result = parseSsh(raw, now) || parseWeb(raw);
      if (!result) {
        skipped += 1;
        return;
      }
      for (let i = 0; i < result.count; i += 1) {
        events.push(Object.assign({ file, line: index + 1, raw }, result.event));
      }
    });
    return { events, lines, skipped };
  }

  const api = { parseLog };
  root.LogTriage = Object.assign(root.LogTriage || {}, api);
  if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
