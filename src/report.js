'use strict';

const MARK = { pass: '✓', warn: '!', fail: '✗', info: 'i' };

function text(report) {
  const lines = [`\n${report.domain}: ${report.status.toUpperCase()}`];
  for (const c of report.checks) lines.push(` ${MARK[c.status]} ${c.title.padEnd(16)} ${c.detail}`);
  const fixes = report.checks.filter((c) => c.fix && (c.status === 'fail' || c.status === 'warn'));
  if (fixes.length) {
    lines.push('\nFix:');
    fixes.sort((a, b) => (a.status === 'fail' ? 0 : 1) - (b.status === 'fail' ? 0 : 1)).forEach((c, i) => lines.push(` ${i + 1}. ${c.title}: ${c.fix}`));
  }
  return `${lines.join('\n')}\n`;
}

const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/[<>]/g, (ch) => (ch === '<' ? '&lt;' : '&gt;'));

function markdown(reports) {
  const out = ['## Email DNS check', ''];
  for (const r of reports) {
    out.push(`### ${MARK[r.status]} ${esc(r.domain)}`, '', '| | Check | Result | Fix |', '|---|---|---|---|');
    for (const c of r.checks) out.push(`| ${MARK[c.status]} | ${esc(c.title)} | ${esc(c.detail)} | ${esc(c.fix)} |`);
    out.push('');
  }
  return out.join('\n');
}

module.exports = { text, markdown };
