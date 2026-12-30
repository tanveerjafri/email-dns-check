'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { checkDomain } = require('../src/checks');

const KEY2048 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'A'.repeat(340);
const KEY1024 = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ' + 'B'.repeat(170);

function fakeResolver(txt, mx = {}) {
  return {
    txt: async (name) => txt[name] || [],
    mx: async (name) => mx[name] || [],
  };
}

const byId = (report) => Object.fromEntries(report.checks.map((c) => [c.id, c]));

test('a well set up domain passes', async () => {
  const r = fakeResolver({
    'good.example': ['v=spf1 include:_spf.google.com ~all', 'google-site-verification=abc'],
    '_spf.google.com': ['v=spf1 include:_netblocks.google.com ~all'],
    '_netblocks.google.com': ['v=spf1 ip4:35.190.247.0/24 ~all'],
    '_dmarc.good.example': ['v=DMARC1; p=reject; rua=mailto:dmarc@good.example'],
    'google._domainkey.good.example': [`v=DKIM1; k=rsa; p=${KEY2048}`],
  }, { 'good.example': [{ exchange: 'smtp.google.com', priority: 1 }] });
  const report = await checkDomain('good.example', { resolver: r });
  const c = byId(report);
  assert.strictEqual(report.status, 'pass');
  assert.strictEqual(c.spf_lookups.detail, '2 of 10 DNS lookups used.');
  assert.match(c.dkim.detail, /google/);
});

test('missing records fail with fixes', async () => {
  const report = await checkDomain('bare.example', { resolver: fakeResolver({}) });
  const c = byId(report);
  assert.strictEqual(report.status, 'fail');
  assert.strictEqual(c.spf.status, 'fail');
  assert.strictEqual(c.dmarc.status, 'fail');
  assert.strictEqual(c.dkim.status, 'warn');
  assert.ok(c.dmarc.fix.includes('_dmarc.bare.example'));
});

test('too many SPF lookups and +all fail', async () => {
  const txt = { 'many.example': ['v=spf1 +all ' + Array.from({ length: 11 }, (_, i) => `include:s${i}.example`).join(' ')] };
  for (let i = 0; i < 11; i += 1) txt[`s${i}.example`] = ['v=spf1 ip4:10.0.0.1 -all'];
  const c = byId(await checkDomain('many.example', { resolver: fakeResolver(txt) }));
  assert.strictEqual(c.spf.status, 'fail');
  assert.strictEqual(c.spf_lookups.status, 'fail');
  assert.match(c.spf_lookups.detail, /^11 DNS lookups/);
});

test('two SPF records fail', async () => {
  const c = byId(await checkDomain('two.example', { resolver: fakeResolver({ 'two.example': ['v=spf1 -all', 'v=spf1 ~all'] }) }));
  assert.strictEqual(c.spf.status, 'fail');
});

test('p=none warns, inherited DMARC is found, weak DKIM warns, custom selector is used', async () => {
  const r = fakeResolver({
    'mail.org.example': ['v=spf1 -all'],
    '_dmarc.org.example': ['v=DMARC1; p=none'],
    'custom1._domainkey.mail.org.example': [`v=DKIM1; p=${KEY1024}`],
  });
  const c = byId(await checkDomain('mail.org.example', { resolver: r, selectors: ['custom1'] }));
  assert.strictEqual(c.dmarc.status, 'warn');
  assert.match(c.dmarc.detail, /inherited from org\.example/);
  assert.strictEqual(c.dmarc_reports.status, 'warn');
  assert.strictEqual(c.dkim.status, 'pass');
  assert.strictEqual(c.dkim_strength.status, 'warn');
});

test('two includes of the same domain are not a loop and both count', async () => {
  const r = fakeResolver({ 'd.example': ['v=spf1 include:x.example include:y.example -all'], 'x.example': ['v=spf1 include:z.example -all'], 'y.example': ['v=spf1 include:z.example -all'], 'z.example': ['v=spf1 ip4:10.0.0.1 -all'] });
  const c = byId(await checkDomain('d.example', { resolver: r }));
  assert.strictEqual(c.spf_loop, undefined);
  assert.strictEqual(c.spf_lookups.detail, '4 of 10 DNS lookups used.');
});

test('include loops are caught', async () => {
  const r = fakeResolver({ 'a.example': ['v=spf1 include:b.example -all'], 'b.example': ['v=spf1 include:a.example -all'] });
  const c = byId(await checkDomain('a.example', { resolver: r }));
  assert.strictEqual(c.spf_loop.status, 'fail');
});

test('bad input and email addresses', async () => {
  assert.strictEqual((await checkDomain('not a domain', { resolver: fakeResolver({}) })).status, 'fail');
  assert.strictEqual((await checkDomain('jane@good.example', { resolver: fakeResolver({}) })).domain, 'good.example');
});

test('DNS errors are reported, not thrown', async () => {
  const r = { txt: async () => { const e = new Error('timeout'); e.code = 'ETIMEOUT'; throw e; }, mx: async () => [] };
  const report = await checkDomain('slow.example', { resolver: r });
  assert.strictEqual(report.checks[0].id, 'dns');
});
