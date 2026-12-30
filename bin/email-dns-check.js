#!/usr/bin/env node
'use strict';

const { checkDomain } = require('../src/checks');
const { text } = require('../src/report');
const pkg = require('../package.json');

const HELP = `Usage: email-dns-check <domain> [more domains] [options]

Checks MX, SPF (with the 10-lookup limit), DMARC, DKIM, MTA-STS, TLS-RPT and BIMI.

Options:
  --selector a,b   DKIM selectors to check besides the common ones
  --json           Print JSON
  --strict         Exit with code 1 on warnings too (default: only on failures)
  --version        Print the version
`;

async function main(argv) {
  const domains = [];
  const selectors = [];
  let json = false;
  let strict = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { process.stdout.write(HELP); return 0; }
    if (a === '--version') { process.stdout.write(`${pkg.version}\n`); return 0; }
    if (a === '--json') json = true;
    else if (a === '--strict') strict = true;
    else if (a === '--selector') selectors.push(...String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean));
    else if (a.startsWith('--selector=')) selectors.push(...a.slice(11).split(',').map((s) => s.trim()).filter(Boolean));
    else if (a.startsWith('-')) { process.stderr.write(`Unknown option ${a}\n${HELP}`); return 2; }
    else domains.push(a);
  }
  if (!domains.length) { process.stderr.write(HELP); return 2; }
  const reports = [];
  for (const d of domains) reports.push(await checkDomain(d, { selectors }));
  if (json) process.stdout.write(`${JSON.stringify(reports.length > 1 ? reports : reports[0], null, 2)}\n`);
  else reports.forEach((r) => process.stdout.write(text(r)));
  const bad = reports.some((r) => r.status === 'fail' || (strict && r.status === 'warn'));
  return bad ? 1 : 0;
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (err) => { process.stderr.write(`${err.stack || err}\n`); process.exitCode = 2; });
