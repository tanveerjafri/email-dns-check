'use strict';

const dns = require('node:dns').promises;

const DEFAULT_SELECTORS = [
  'google', 'selector1', 'selector2', 'default', 'dkim', 'mail', 'smtp', 's1', 's2', 'k1', 'k2', 'k3',
  'mandrill', 'mxvault', 'zoho', 'zmail', 'protonmail', 'protonmail2', 'protonmail3', 'fm1', 'fm2', 'fm3',
  'everlytickey1', 'everlytickey2', 'hs1', 'hs2', 'cm', 'mailjet', 'sig1', 'turbo-smtp', 'key1', 'key2',
];

const NOT_FOUND = new Set(['ENODATA', 'ENOTFOUND', 'ENODOMAIN', 'NXDOMAIN']);

/** Resolver with lookups that return [] instead of throwing when a name has no records. */
function makeResolver(base = dns) {
  const wrap = (fn) => async (name) => {
    try {
      return await fn.call(base, name);
    } catch (err) {
      if (NOT_FOUND.has(err.code)) return [];
      throw err;
    }
  };
  return {
    txt: async (name) => (await wrap(base.resolveTxt)(name)).map((parts) => parts.join('')),
    mx: wrap(base.resolveMx),
    /** False only when every lookup says the name does not exist. */
    exists: async (name) => {
      for (const fn of [base.resolveNs, base.resolve4, base.resolveMx, base.resolveTxt]) {
        try {
          await fn.call(base, name);
          return true;
        } catch (err) {
          if (err.code !== 'ENOTFOUND') return true;
        }
      }
      return false;
    },
  };
}

const result = (id, title, status, detail, fix = '') => ({ id, title, status, detail, fix });

async function checkMx(r, domain) {
  const mx = await r.mx(domain);
  if (!mx.length) return result('mx', 'MX records', 'warn', 'No MX records, so this domain cannot receive email.', 'Add MX records if this domain should receive email.');
  if (mx.length === 1 && (mx[0].exchange === '' || mx[0].exchange === '.')) return result('mx', 'MX records', 'info', 'Null MX: this domain says it receives no email.');
  const hosts = mx.sort((a, b) => a.priority - b.priority).map((m) => `${m.exchange} (${m.priority})`);
  return result('mx', 'MX records', 'pass', hosts.join(', '));
}

/** Count the DNS lookups an SPF record needs, following include and redirect. */
async function spfLookups(r, domain, path = []) {
  // Only an include back to a domain on the current path is a loop; two includes of the same domain are fine.
  if (path.includes(domain) || path.length > 12) return { count: 0, loop: path.includes(domain), ptr: false, missing: [] };
  const here = [...path, domain];
  const records = (await r.txt(domain)).filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (!records.length) return { count: 0, loop: false, ptr: false, missing: [domain] };
  let count = 0; let ptr = false; let loop = false; const missing = [];
  for (const term of records[0].split(/\s+/).slice(1)) {
    const t = term.replace(/^[+\-~?]/, '').toLowerCase();
    const include = t.match(/^include:(.+)$/) || t.match(/^redirect=(.+)$/);
    if (include) {
      count += 1;
      const sub = await spfLookups(r, include[1].toLowerCase(), here);
      count += sub.count; ptr = ptr || sub.ptr; loop = loop || sub.loop; missing.push(...sub.missing);
    } else if (/^(a|mx|exists)([:/]|$)/.test(t)) {
      count += 1;
    } else if (/^ptr([:/]|$)/.test(t)) {
      count += 1; ptr = true;
    }
  }
  return { count, loop, ptr, missing };
}

async function checkSpf(r, domain) {
  const records = (await r.txt(domain)).filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (!records.length) return [result('spf', 'SPF', 'fail', 'No SPF record.', 'Publish one TXT record starting with v=spf1 that lists every service that sends mail for this domain, ending in ~all or -all.')];
  if (records.length > 1) return [result('spf', 'SPF', 'fail', `${records.length} SPF records. Receivers treat this as an error.`, 'Merge them into a single v=spf1 record.')];
  const spf = records[0];
  const out = [];
  const all = (spf.match(/\s([+\-~?]?)all\b/i) || [])[1];
  const hasRedirect = /\sredirect=/i.test(spf);
  if (all === undefined && !hasRedirect) out.push(result('spf', 'SPF', 'warn', spf, 'End the record with ~all or -all so receivers know what to do with other senders.'));
  else if (all === '+' || (all === '' && !hasRedirect)) out.push(result('spf', 'SPF', 'fail', spf, '+all lets anyone send as this domain. Use ~all or -all.'));
  else if (all === '?') out.push(result('spf', 'SPF', 'warn', spf, '?all gives no protection. Use ~all or -all.'));
  else out.push(result('spf', 'SPF', 'pass', spf));

  const lookups = await spfLookups(r, domain);
  if (lookups.count > 10) out.push(result('spf_lookups', 'SPF lookups', 'fail', `${lookups.count} DNS lookups. The limit is 10, so SPF fails for some receivers.`, 'Remove services you no longer use, or replace include: with ip4:/ip6: ranges.'));
  else if (lookups.count >= 9) out.push(result('spf_lookups', 'SPF lookups', 'warn', `${lookups.count} of 10 DNS lookups used.`, 'You are close to the limit of 10. Adding one more service will break SPF.'));
  else out.push(result('spf_lookups', 'SPF lookups', 'pass', `${lookups.count} of 10 DNS lookups used.`));
  if (lookups.missing.length) out.push(result('spf_includes', 'SPF includes', 'warn', `No SPF record at: ${lookups.missing.join(', ')}.`, 'Remove or fix includes that point at domains without SPF.'));
  if (lookups.ptr) out.push(result('spf_ptr', 'SPF ptr', 'warn', 'Uses the ptr mechanism, which is slow and discouraged.', 'Replace ptr with ip4:, ip6: or include:.'));
  if (lookups.loop) out.push(result('spf_loop', 'SPF loop', 'fail', 'An include points back to a record already included.', 'Remove the include loop.'));
  return out;
}

function tags(record) {
  const map = {};
  for (const part of record.split(';')) {
    const [k, ...v] = part.split('=');
    if (k && v.length) map[k.trim().toLowerCase()] = v.join('=').trim();
  }
  return map;
}

async function checkDmarc(r, domain) {
  // Look at the domain, then its parent domains, since DMARC can be set at the organizational domain.
  const labels = domain.split('.');
  for (let i = 0; i <= labels.length - 2; i += 1) {
    const name = labels.slice(i).join('.');
    const records = (await r.txt(`_dmarc.${name}`)).filter((t) => /^v=DMARC1\s*(;|$)/i.test(t));
    if (!records.length) continue;
    const from = name === domain ? '' : ` (inherited from ${name})`;
    if (records.length > 1) return [result('dmarc', 'DMARC', 'fail', `${records.length} DMARC records${from}.`, 'Keep exactly one _dmarc TXT record.')];
    const t = tags(records[0]);
    const policy = (name === domain ? t.p : (t.sp || t.p) || '').toLowerCase();
    const out = [];
    if (policy === 'reject' || policy === 'quarantine') out.push(result('dmarc', 'DMARC', 'pass', `p=${policy}${from}: ${records[0]}`));
    else if (policy === 'none') out.push(result('dmarc', 'DMARC', 'warn', `p=none${from}: monitoring only, spoofed mail is still delivered.`, 'Once reports show your real senders pass, move to p=quarantine, then p=reject.'));
    else out.push(result('dmarc', 'DMARC', 'fail', `No valid p= policy${from}: ${records[0]}`, 'Add p=none, p=quarantine or p=reject.'));
    if (!t.rua) out.push(result('dmarc_reports', 'DMARC reports', 'warn', 'No rua= address, so you get no reports.', 'Add rua=mailto:you@yourdomain to see who sends mail as your domain.'));
    else out.push(result('dmarc_reports', 'DMARC reports', 'pass', `Reports go to ${t.rua}`));
    if (t.pct && Number(t.pct) < 100) out.push(result('dmarc_pct', 'DMARC pct', 'info', `The policy applies to ${t.pct}% of failing mail.`));
    return out;
  }
  return [result('dmarc', 'DMARC', 'fail', 'No DMARC record.', `Publish a TXT record at _dmarc.${domain}, starting with v=DMARC1; p=none; rua=mailto:you@${domain}`)];
}

async function checkDkim(r, domain, selectors) {
  const found = [];
  const weak = [];
  const revoked = [];
  await Promise.all(selectors.map(async (sel) => {
    const records = (await r.txt(`${sel}._domainkey.${domain}`)).filter((t) => /(^|;)\s*p=/i.test(t) || /v=DKIM1/i.test(t));
    if (!records.length) return;
    const p = (tags(records[0]).p || '').replace(/\s+/g, '');
    if (!p) { revoked.push(sel); return; }
    found.push(sel);
    // An RSA key of 1024 bits is about 216 base64 characters; 2048 bits is about 392.
    if (!/k=ed25519/i.test(records[0]) && p.length < 300) weak.push(sel);
  }));
  const out = [];
  if (found.length) out.push(result('dkim', 'DKIM', 'pass', `Keys found at selector${found.length > 1 ? 's' : ''}: ${found.sort().join(', ')}.`));
  else out.push(result('dkim', 'DKIM', 'warn', `No DKIM key at the ${selectors.length} selectors checked.`, 'Turn on DKIM signing with your email provider, or pass your selector with --selector (it is in the DKIM-Signature header, s=).'));
  if (weak.length) out.push(result('dkim_strength', 'DKIM key size', 'warn', `Shorter than 2048 bits: ${weak.sort().join(', ')}.`, 'Rotate to a 2048-bit key.'));
  if (revoked.length) out.push(result('dkim_revoked', 'DKIM revoked', 'info', `Empty (revoked) keys at: ${revoked.sort().join(', ')}.`));
  return out;
}

async function checkExtras(r, domain) {
  const out = [];
  const sts = (await r.txt(`_mta-sts.${domain}`)).some((t) => /^v=STSv1/i.test(t));
  out.push(result('mta_sts', 'MTA-STS', 'info', sts ? 'Published.' : 'Not published (optional: forces encrypted delivery to you).'));
  const tls = (await r.txt(`_smtp._tls.${domain}`)).some((t) => /^v=TLSRPTv1/i.test(t));
  out.push(result('tls_rpt', 'TLS reporting', 'info', tls ? 'Published.' : 'Not published (optional: reports delivery encryption problems).'));
  const bimi = (await r.txt(`default._bimi.${domain}`)).some((t) => /^v=BIMI1/i.test(t));
  out.push(result('bimi', 'BIMI', 'info', bimi ? 'Published.' : 'Not published (optional: shows your logo in some inboxes; needs DMARC enforcement).'));
  return out;
}

/**
 * Run every check for a domain.
 * @param {string} domain
 * @param {{selectors?: string[], resolver?: object}} options
 */
async function checkDomain(domain, options = {}) {
  const clean = String(domain).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^.*@/, '').replace(/\/.*$/, '').replace(/\.$/, '');
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(clean)) {
    return { domain: clean, status: 'fail', checks: [result('domain', 'Domain', 'fail', `"${domain}" is not a domain name.`)] };
  }
  const r = options.resolver || makeResolver();
  const selectors = [...new Set([...(options.selectors || []), ...DEFAULT_SELECTORS])];
  let checks;
  if (r.exists && !(await r.exists(clean))) {
    return { domain: clean, status: 'fail', checks: [result('dns', 'DNS', 'fail', `${clean} was not found in DNS, or DNS can't be reached from here.`, 'Check the spelling and your network, then try again.')] };
  }
  try {
    checks = [
      await checkMx(r, clean),
      ...(await checkSpf(r, clean)),
      ...(await checkDmarc(r, clean)),
      ...(await checkDkim(r, clean, selectors)),
      ...(await checkExtras(r, clean)),
    ];
  } catch (err) {
    checks = [result('dns', 'DNS', 'fail', `DNS lookup failed: ${err.code || err.message}.`, 'Check the domain and your network, then try again.')];
  }
  const status = checks.some((c) => c.status === 'fail') ? 'fail' : checks.some((c) => c.status === 'warn') ? 'warn' : 'pass';
  return { domain: clean, status, checks };
}

module.exports = { checkDomain, makeResolver, spfLookups, DEFAULT_SELECTORS };
