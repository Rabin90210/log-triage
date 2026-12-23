/*
 * Detection rules. Each rule reads the parsed events and returns alerts.
 * Technique IDs refer to MITRE ATT&CK (https://attack.mitre.org).
 */
(function (root) {
  'use strict';

  const MINUTE = 60 * 1000;

  const DEFAULTS = {
    bruteForceFailures: 5,
    bruteForceMinutes: 10,
    sprayUsers: 5,
    scanNotFound: 15,
    nightStart: 22,
    nightEnd: 6,
  };

  const SEVERITIES = ['critical', 'high', 'medium', 'low'];

  const PAYLOADS = [
    { name: 'SQL injection', re: /\bunion(?:\s|\/\*.*?\*\/)+(?:all(?:\s|\/\*.*?\*\/)+)?select\b|'\s*(?:or|and)\s+['\d][^=]{0,20}=|\bsleep\s*\(\s*\d|;\s*drop\s+table/i },
    { name: 'Path traversal', re: /\.\.[\\/]|\/etc\/(?:passwd|shadow)\b/i },
    { name: 'Cross-site scripting', re: /<script\b|\bonerror\s*=|javascript:/i },
    { name: 'Command injection', re: /(?:;|\||`|\$\()\s*(?:cat|wget|curl|bash|sh|id|whoami)\b/i },
    { name: 'Log4Shell lookup', re: /\$\{jndi:/i },
  ];

  function groupBy(items, keyOf) {
    const groups = new Map();
    for (const item of items) {
      const key = keyOf(item);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    }
    return groups;
  }

  /*
   * Sliding window. Returns each run of events in which some window of
   * `windowMs` holds at least `min` events (or `min` different values of
   * `distinctOf`). Overlapping windows merge, so one attack is one alert.
   */
  function findBursts(events, windowMs, min, distinctOf) {
    const spans = [];
    const seen = new Map();
    let left = 0;
    for (let right = 0; right < events.length; right += 1) {
      const key = distinctOf ? distinctOf(events[right]) : right;
      seen.set(key, (seen.get(key) || 0) + 1);
      while (events[right].time - events[left].time > windowMs) {
        const old = distinctOf ? distinctOf(events[left]) : left;
        if (seen.get(old) === 1) seen.delete(old);
        else seen.set(old, seen.get(old) - 1);
        left += 1;
      }
      if (seen.size >= min) {
        const last = spans[spans.length - 1];
        if (last && left <= last[1]) last[1] = right;
        else spans.push([left, right]);
      }
    }
    return spans.map(([a, b]) => events.slice(a, b + 1));
  }

  // Attackers often encode payloads once or twice to slip past filters.
  function decodePath(path) {
    let out = path;
    for (let i = 0; i < 2; i += 1) {
      try {
        out = decodeURIComponent(out.replace(/\+/g, ' '));
      } catch (e) {
        break;
      }
    }
    return out;
  }

  const unique = (items) => [...new Set(items)];
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

  function listSome(items, max) {
    const all = unique(items).map((x) => x || '(blank)');
    const more = all.length - max;
    return all.slice(0, max).join(', ') + (more > 0 ? ` and ${more} more` : '');
  }

  function isNight(time, start, end) {
    const hour = new Date(time).getUTCHours();
    return start > end ? hour >= start || hour < end : hour >= start && hour < end;
  }

  const RULES = [
    function compromisedLogin(events, cfg) {
      const out = [];
      const ssh = events.filter((e) => e.source === 'ssh');
      for (const [ip, list] of groupBy(ssh, (e) => e.ip)) {
        const fails = list.filter((e) => e.kind === 'login_failed');
        const logins = list.filter((e) => e.kind === 'login_ok');
        for (const burst of findBursts(fails, cfg.bruteForceMinutes * MINUTE, cfg.bruteForceFailures)) {
          const start = burst[0].time;
          const end = burst[burst.length - 1].time;
          const hit = logins.find((e) => e.time >= start && e.time <= end + 30 * MINUTE);
          if (!hit) continue;
          out.push({
            rule: 'Login succeeded after repeated failures',
            severity: 'critical',
            technique: ['T1078', 'Valid Accounts'],
            ip,
            summary: `${ip} logged in as ${hit.user} after ${plural(burst.length, 'failed attempt')}. The password may have been guessed.`,
            advice: `Treat ${hit.user} as compromised: end its sessions, reset its password and keys, block ${ip}, then review what the account did after logging in.`,
            evidence: burst.concat(hit).sort((a, b) => a.time - b.time),
          });
        }
      }
      return out;
    },

    function bruteForce(events, cfg) {
      const out = [];
      const fails = events.filter((e) => e.kind === 'login_failed');
      for (const [ip, list] of groupBy(fails, (e) => e.ip)) {
        for (const burst of findBursts(list, cfg.bruteForceMinutes * MINUTE, cfg.bruteForceFailures)) {
          const users = unique(burst.map((e) => e.user));
          if (users.length >= cfg.sprayUsers) continue; // reported as spraying
          out.push({
            rule: 'SSH brute force',
            severity: burst.length >= cfg.bruteForceFailures * 4 ? 'high' : 'medium',
            technique: ['T1110.001', 'Password Guessing'],
            ip,
            summary: `${plural(burst.length, 'failed login')} from ${ip} against ${listSome(users, 3)}.`,
            advice: `Block ${ip}, turn off SSH password logins in favour of keys, and add rate limiting such as fail2ban.`,
            evidence: burst,
          });
        }
      }
      return out;
    },

    function passwordSpray(events, cfg) {
      const out = [];
      const fails = events.filter((e) => e.kind === 'login_failed');
      for (const [ip, list] of groupBy(fails, (e) => e.ip)) {
        for (const burst of findBursts(list, cfg.bruteForceMinutes * MINUTE, cfg.sprayUsers, (e) => e.user)) {
          const users = unique(burst.map((e) => e.user));
          out.push({
            rule: 'Password spraying',
            severity: 'high',
            technique: ['T1110.003', 'Password Spraying'],
            ip,
            summary: `${ip} tried ${users.length} different usernames: ${listSome(users, 4)}.`,
            advice: `Block ${ip}, check the targeted accounts for weak passwords, and require multi-factor login.`,
            evidence: burst,
          });
        }
      }
      return out;
    },

    // root exists on every Linux server, so attackers always know the username.
    function rootLogin(events) {
      const root = events.filter((e) => e.source === 'ssh' && e.user === 'root');
      return [...groupBy(root, (e) => e.ip)].map(([ip, list]) => {
        const logins = list.filter((e) => e.kind === 'login_ok').length;
        const failed = list.length - logins;
        return {
          rule: logins ? 'Direct root login' : 'Root login attempt',
          severity: logins ? 'high' : 'low',
          technique: logins ? ['T1078.003', 'Local Accounts'] : ['T1110', 'Brute Force'],
          ip,
          summary: logins
            ? `${ip} logged in directly as root (${plural(logins, 'time')}, ${plural(failed, 'failed attempt')}).`
            : `${ip} tried to log in as root ${plural(failed, 'time')} and failed.`,
          advice: logins
            ? 'Confirm who this was. Then set PermitRootLogin no in sshd_config and have staff use their own accounts with sudo, so actions can be traced to a person.'
            : 'Check that PermitRootLogin is set to no in sshd_config, so guessing the root password cannot work.',
          evidence: list,
        };
      });
    },

    function nightLogin(events, cfg) {
      const night = events.filter((e) => e.kind === 'login_ok' && isNight(e.time, cfg.nightStart, cfg.nightEnd));
      return [...groupBy(night, (e) => JSON.stringify([e.user, e.ip])).values()].map((list) => ({
        rule: 'Login outside working hours',
        severity: 'low',
        technique: ['T1078', 'Valid Accounts'],
        ip: list[0].ip,
        summary: `${list[0].user} logged in from ${list[0].ip} at an unusual hour (${plural(list.length, 'time')}).`,
        advice: `Ask ${list[0].user} whether this was them. If it was a scheduled job, record it as expected.`,
        evidence: list,
      }));
    },

    function webAttack(events) {
      const hits = [];
      for (const e of events) {
        if (e.source !== 'web') continue;
        const path = decodePath(e.path);
        const payload = PAYLOADS.find((p) => p.re.test(path) || p.re.test(e.agent));
        if (payload) hits.push({ e, name: payload.name });
      }
      return [...groupBy(hits, (h) => h.e.ip)].map(([ip, list]) => {
        const evidence = list.map((h) => h.e);
        const served = evidence.filter((e) => e.status >= 200 && e.status < 300).length;
        return {
          rule: 'Web attack attempt',
          severity: served ? 'high' : 'medium',
          technique: ['T1190', 'Exploit Public-Facing Application'],
          ip,
          summary: `${plural(list.length, 'malicious request')} from ${ip}: ${listSome(list.map((h) => h.name), 3)}. ${served ? `The server answered ${served} with success.` : 'The server refused all of them.'}`,
          advice: served
            ? 'Check what the successful responses returned, fix the input handling on those pages, and look for follow-up activity from the same address.'
            : `Confirm the targeted pages validate their input, and consider blocking ${ip}.`,
          evidence,
        };
      });
    },

    function webScan(events, cfg) {
      const out = [];
      const missing = events.filter((e) => e.source === 'web' && e.status === 404);
      for (const [ip, list] of groupBy(missing, (e) => e.ip)) {
        for (const burst of findBursts(list, 5 * MINUTE, cfg.scanNotFound, (e) => e.path)) {
          out.push({
            rule: 'Web content scanning',
            severity: 'medium',
            technique: ['T1595.003', 'Wordlist Scanning'],
            ip,
            summary: `${ip} asked for ${unique(burst.map((e) => e.path)).length} pages that do not exist, such as ${listSome(burst.map((e) => e.path), 3)}.`,
            advice: `Rate-limit or block ${ip}, and make sure files such as .env, .git and backups are not reachable.`,
            evidence: burst,
          });
        }
      }
      return out;
    },
  ];

  function detect(events, settings) {
    const cfg = Object.assign({}, DEFAULTS, settings);
    const sorted = [...events].sort((a, b) => a.time - b.time);
    const alerts = RULES.flatMap((rule) => rule(sorted, cfg));
    for (const alert of alerts) {
      alert.first = alert.evidence[0].time;
      alert.last = alert.evidence[alert.evidence.length - 1].time;
    }
    alerts.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.last - a.last);
    alerts.forEach((alert, i) => { alert.id = i + 1; });
    return alerts;
  }

  // Log text is attacker-controlled. A cell starting with = + - @ would run as
  // a formula when the CSV is opened in a spreadsheet, so prefix it with '.
  function csvCell(value) {
    let text = String(value);
    if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return `"${text.replace(/"/g, '""')}"`;
  }

  function alertsToCsv(alerts) {
    const iso = (t) => new Date(t).toISOString().slice(0, 19).replace('T', ' ');
    const rows = alerts.map((a) => [a.severity, a.rule, a.technique[0], a.ip, iso(a.first), iso(a.last), a.evidence.length, a.summary, a.advice]);
    return [['severity', 'rule', 'mitre_technique', 'source_ip', 'first_seen', 'last_seen', 'events', 'summary', 'recommended_action'], ...rows]
      .map((row) => row.map(csvCell).join(','))
      .join('\r\n');
  }

  const api = { DEFAULTS, SEVERITIES, detect, alertsToCsv, findBursts };
  root.LogTriage = Object.assign(root.LogTriage || {}, api);
  if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
