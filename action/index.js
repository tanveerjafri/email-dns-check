'use strict';

// GitHub Action entry point. Uses no packages: reads inputs from INPUT_* variables
// and writes the job summary to GITHUB_STEP_SUMMARY.
const fs = require('node:fs');
const { checkDomain } = require('../src/checks');
const { text, markdown } = require('../src/report');

const input = (name) => (process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] || '').trim();
const list = (value) => value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

async function run() {
  const domains = list(input('domains'));
  const selectors = list(input('selectors'));
  const failOn = (input('fail-on') || 'fail').toLowerCase();
  if (!domains.length) {
    console.log('::error::Set the domains input, for example: domains: example.com');
    return 1;
  }
  const reports = [];
  for (const d of domains) {
    const r = await checkDomain(d, { selectors });
    reports.push(r);
    process.stdout.write(text(r));
    for (const c of r.checks) {
      if (c.status === 'fail') console.log(`::error title=${r.domain} ${c.title}::${c.detail} ${c.fix}`.trim());
      else if (c.status === 'warn') console.log(`::warning title=${r.domain} ${c.title}::${c.detail} ${c.fix}`.trim());
    }
  }
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown(reports)}\n`);
  if (process.env.GITHUB_OUTPUT) {
    const worst = reports.some((r) => r.status === 'fail') ? 'fail' : reports.some((r) => r.status === 'warn') ? 'warn' : 'pass';
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `status=${worst}\n`);
  }
  if (failOn === 'never') return 0;
  return reports.some((r) => r.status === 'fail' || (failOn === 'warn' && r.status === 'warn')) ? 1 : 0;
}

run().then((code) => { process.exitCode = code; }, (err) => { console.log(`::error::${err.message}`); process.exitCode = 1; });
