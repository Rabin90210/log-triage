/*
 * The page itself: loads files, runs the rules, draws the results.
 * Log lines are untrusted, so text is only ever added with textContent.
 * innerHTML is never used.
 */
(function () {
  'use strict';

  const { parseLog, detect, alertsToCsv, DEFAULTS } = window.LogTriage;
  const MAX_BYTES = 50 * 1024 * 1024;
  const MAX_EVIDENCE = 200;
  const SVG = 'http://www.w3.org/2000/svg';
  const HOUR = 3600000;
  // A different shape per severity, so color is never the only signal.
  const SHAPES = { critical: 'M6 0l6 6-6 6-6-6z', high: 'M6 1l6 10H0z', medium: 'M1 1h10v10H1z', low: 'M6 1a5 5 0 100 10A5 5 0 006 1z' };

  const $ = (id) => document.getElementById(id);
  const state = { events: [], alerts: [], settings: { ...DEFAULTS } };

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    Object.assign(node, props);
    node.append(...children);
    return node;
  }

  function svg(tag, attrs, ...children) {
    const node = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
    node.append(...children);
    return node;
  }

  const fmt = (t) => new Date(t).toLocaleString('en-AU', { timeZone: 'UTC', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
  const clock = (t) => new Date(t).toISOString().slice(11, 16);
  const dayOf = (t) => new Date(t).toLocaleDateString('en-AU', { timeZone: 'UTC', day: 'numeric', month: 'short' });

  // ---------- loading ----------

  function load(files, label) {
    const events = [];
    const problems = [];
    for (const { name, text } of files) {
      const result = parseLog(text, { file: name });
      for (const e of result.events) events.push(e);
      if (!result.events.length) problems.push(`${name}: no SSH logins or web requests found.`);
      else if (result.skipped) problems.push(`${name}: skipped ${result.skipped.toLocaleString()} of ${result.lines.toLocaleString()} lines in a format this tool does not read.`);
    }
    state.events = events;
    $('source').textContent = label;
    showNotice(problems.join(' '));
    analyse();
  }

  function showNotice(text) {
    $('notice').textContent = text;
    $('notice').hidden = !text;
  }

  function loadSample() {
    load(Object.entries(window.LogTriageSamples).map(([name, text]) => ({ name, text })), 'Showing made-up sample logs. Open your own to analyse them; they stay on this computer.');
  }

  async function loadFiles(list) {
    const files = [...list];
    if (!files.length) return;
    if (files.reduce((sum, f) => sum + f.size, 0) > MAX_BYTES) {
      showNotice('Those files are over the 50 MB limit. Try a shorter time range.');
      return;
    }
    try {
      const read = await Promise.all(files.map(async (f) => ({ name: f.name, text: await f.text() })));
      load(read, `Showing ${files.map((f) => f.name).join(', ')}. Nothing was uploaded.`);
    } catch (error) {
      showNotice('Those files could not be read. Check they are plain text logs and try again.');
    }
  }

  function analyse() {
    state.alerts = detect(state.events, state.settings);
    renderHeadline();
    renderStats();
    renderTimeline();
    renderSources();
    renderAlerts();
    $('export').disabled = !state.alerts.length;
  }

  // ---------- drawing ----------

  function renderHeadline() {
    const top = state.alerts[0];
    let text = 'No signs of an attack in these logs.';
    if (!state.events.length) text = 'Nothing to analyse yet. Open an SSH or web server log.';
    else if (top) text = top.summary;
    $('headline').textContent = text;
  }

  function renderStats() {
    const count = (kind) => state.events.filter((e) => e.kind === kind).length;
    const urgent = state.alerts.filter((a) => a.severity === 'critical' || a.severity === 'high').length;
    const rows = [
      ['Critical or high alerts', urgent],
      ['All alerts', state.alerts.length],
      ['Failed logins', count('login_failed')],
      ['Successful logins', count('login_ok')],
      ['Web requests', count('request')],
    ];
    $('stats').replaceChildren(...rows.map(([label, n]) => el('div', {}, el('dt', { textContent: label }), el('dd', { textContent: n.toLocaleString() }))));
  }

  function niceMax(n) {
    const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 50000, 100000, 1000000].find((s) => s * 4 >= n) || Math.ceil(n / 4);
    return { step, max: Math.ceil(n / step) * step };
  }

  function renderTimeline() {
    const logins = state.events.filter((e) => e.source === 'ssh');
    if (!logins.length) {
      $('timeline').replaceChildren(el('p', { className: 'empty', textContent: 'No SSH logins in these logs.' }));
      return;
    }
    let min = Infinity;
    let max = -Infinity;
    for (const e of logins) { min = Math.min(min, e.time); max = Math.max(max, e.time); }
    const size = [1, 2, 3, 6, 12, 24, 168, 720, 8760].map((h) => h * HOUR).find((s) => (max - min) / s <= 30) || (max - min) / 30;
    const start = Math.floor(min / size) * size;
    const buckets = Array.from({ length: Math.floor((max - start) / size) + 1 }, (_, i) => ({ t: start + i * size, failed: 0, ok: 0 }));
    for (const e of logins) buckets[Math.floor((e.time - start) / size)][e.kind === 'login_ok' ? 'ok' : 'failed'] += 1;

    const W = Math.max(280, $('timeline').clientWidth); // draw at real size so text stays readable
    const H = 240, L = 40, R = 18, B = 24, T = 8;
    const { step, max: top } = niceMax(Math.max(...buckets.map((b) => b.failed + b.ok)));
    const y = (v) => H - B - (v / top) * (H - B - T);
    const slot = (W - L - R) / buckets.length;
    const bar = Math.min(24, slot * 0.7);
    const chart = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': 'Failed and successful logins over time' });
    for (let v = 0; v <= top; v += step) {
      chart.append(svg('line', { class: 'grid', x1: L, x2: W - R, y1: y(v), y2: y(v) }), svg('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }, v.toLocaleString()));
    }
    const every = Math.ceil(buckets.length / Math.max(2, Math.floor((W - L - R) / 70)));
    buckets.forEach((b, i) => {
      const x = L + i * slot + (slot - bar) / 2;
      const gap = b.ok && b.failed ? 2 : 0;
      if (b.ok) chart.append(svg('rect', { class: 'bar-ok', x, width: bar, y: y(b.ok), height: y(0) - y(b.ok) }));
      if (b.failed) chart.append(svg('rect', { class: 'bar-failed', x, width: bar, y: y(b.ok + b.failed), height: Math.max(1, y(b.ok) - y(b.ok + b.failed) - gap) }));
      if (i % every === 0) chart.append(svg('text', { x: L + i * slot + slot / 2, y: H - 6, 'text-anchor': 'middle' }, size < 24 * HOUR && max - min < 36 * HOUR ? clock(b.t) : dayOf(b.t)));
      const label = `${fmt(b.t)}\nFailed: ${b.failed}\nSuccessful: ${b.ok}`;
      const hit = svg('rect', { class: 'hit', x: L + i * slot, width: slot, y: T, height: H - B - T, tabindex: 0, role: 'img', 'aria-label': label.replace(/\n/g, ', ') });
      const show = () => {
        const box = hit.getBoundingClientRect();
        const tip = $('tooltip');
        tip.textContent = label;
        tip.hidden = false;
        tip.style.left = `${Math.max(8, Math.min(box.left + box.width / 2 - tip.offsetWidth / 2, window.innerWidth - tip.offsetWidth - 8))}px`;
        tip.style.top = `${Math.max(8, box.top - tip.offsetHeight - 6)}px`;
      };
      const hide = () => { $('tooltip').hidden = true; };
      hit.addEventListener('pointerenter', show);
      hit.addEventListener('focus', show);
      hit.addEventListener('pointerleave', hide);
      hit.addEventListener('blur', hide);
      chart.append(hit);
    });
    $('timeline').replaceChildren(chart);
  }

  function renderSources() {
    const lines = new Map(); // address -> distinct log events, so overlapping alerts count once
    for (const a of state.alerts) {
      if (!lines.has(a.ip)) lines.set(a.ip, new Set());
      for (const e of a.evidence) lines.get(a.ip).add(e);
    }
    const rows = [...lines].map(([ip, set]) => [ip, set.size]).sort((a, b) => b[1] - a[1]).slice(0, 8);
    if (!rows.length) {
      $('sources').replaceChildren(el('p', { className: 'empty', textContent: 'No suspicious addresses.' }));
      return;
    }
    const grid = el('div', { className: 'bars' });
    for (const [ip, n] of rows) {
      const fill = el('div', { className: 'fill' });
      fill.style.width = `${(n / rows[0][1]) * 100}%`;
      const button = el('button', { type: 'button', textContent: ip, title: `Show alerts for ${ip}` });
      button.addEventListener('click', () => {
        $('severity').value = '';
        $('search').value = ip;
        renderAlerts();
        $('alerts').scrollIntoView({ block: 'nearest' });
      });
      grid.append(button, el('div', { className: 'track' }, fill), el('span', { className: 'num', textContent: `${n.toLocaleString()} event${n === 1 ? '' : 's'}` }));
    }
    $('sources').replaceChildren(grid);
  }

  function severityLabel(severity) {
    return el('span', { className: `sev ${severity}` }, svg('svg', { viewBox: '0 0 12 12', 'aria-hidden': 'true' }, svg('path', { d: SHAPES[severity] })), severity[0].toUpperCase() + severity.slice(1));
  }

  function renderAlerts() {
    const severity = $('severity').value;
    const query = $('search').value.trim().toLowerCase();
    const shown = state.alerts.filter((a) => (!severity || a.severity === severity) && (!query || `${a.rule} ${a.ip} ${a.summary} ${a.technique.join(' ')}`.toLowerCase().includes(query)));
    if (!shown.length) {
      $('alerts').replaceChildren(el('p', { className: 'empty', textContent: state.alerts.length ? 'No alerts match these filters.' : 'No alerts.' }));
      return;
    }
    $('alerts').replaceChildren(...shown.map((a) => {
      const details = el('details', { className: 'alert' }, el('summary', {},
        severityLabel(a.severity),
        el('span', { className: 'text' }, el('strong', { textContent: a.rule }), a.summary),
        el('span', { className: 'when', textContent: fmt(a.first) })));
      details.addEventListener('toggle', () => {
        if (!details.open || details.childElementCount > 1) return; // built on first open
        const [id, name] = a.technique;
        const lines = [...new Set(a.evidence.map((e) => `${e.file}:${e.line}  ${e.raw}`))];
        // Keep the end of long lists: that is where a successful login shows up.
        const visible = lines.slice(-MAX_EVIDENCE);
        details.append(el('div', { className: 'detail' },
          el('div', {}, el('h3', { textContent: 'What to do' }), el('p', { textContent: a.advice })),
          el('div', {}, el('h3', { textContent: 'MITRE ATT&CK technique' }), el('a', { href: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, target: '_blank', rel: 'noopener noreferrer', textContent: `${id} ${name}` })),
          el('div', {}, el('h3', { textContent: `Evidence (${visible.length < lines.length ? `last ${visible.length} of ` : ''}${lines.length} log line${lines.length === 1 ? '' : 's'})` }), el('pre', { tabIndex: 0, textContent: visible.join('\n') }))));
      });
      return details;
    }));
  }

  // ---------- controls ----------

  $('sample').addEventListener('click', loadSample);
  $('files').addEventListener('change', (e) => { loadFiles(e.target.files).then(() => { e.target.value = ''; }); });
  $('severity').addEventListener('change', renderAlerts);
  $('search').addEventListener('input', renderAlerts);

  $('export').addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([alertsToCsv(state.alerts)], { type: 'text/csv' }));
    el('a', { href: url, download: 'alerts.csv' }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  for (const input of $('settings').elements) input.value = state.settings[input.name];
  $('settings').addEventListener('submit', (e) => e.preventDefault());
  $('settings').addEventListener('change', (e) => {
    if (!e.target.reportValidity() || e.target.value === '') return;
    state.settings[e.target.name] = Number(e.target.value);
    analyse();
  });

  let resizeTimer;
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(renderTimeline, 100);
  });

  window.addEventListener('dragover', (e) => { e.preventDefault(); document.body.classList.add('dragging'); });
  window.addEventListener('dragleave', (e) => { if (!e.relatedTarget) document.body.classList.remove('dragging'); });
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    document.body.classList.remove('dragging');
    loadFiles(e.dataTransfer.files);
  });

  loadSample();
}());
