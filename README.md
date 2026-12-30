# Email DNS check

Find out why a domain's email lands in spam, from your terminal or on a schedule in GitHub Actions. It checks the DNS records that Gmail, Outlook and Yahoo look at, and tells you exactly what to change.

No dependencies: just Node.js 18 or newer.

```
$ npx github:tanveerjafri/email-dns-check yourdomain.com
```

## What it checks

| Check | Fails when | Warns when |
|---|---|---|
| **SPF** | No record, two records, `+all`, an include loop | `?all`, no `all` at the end, `ptr`, includes that point nowhere |
| **SPF lookups** | More than 10 DNS lookups (SPF then fails at many receivers) | 9 or 10 lookups, one service away from breaking |
| **DMARC** | No record, two records, no valid policy | `p=none` (monitoring only), no `rua` report address |
| **DKIM** | | No key at 32 common selectors (Google, Microsoft 365, Zoho, Proton, Fastmail, Mailchimp, SendGrid and others) or at the ones you pass, keys shorter than 2048 bits |
| **MX** | | No MX records |
| **MTA-STS, TLS-RPT, BIMI** | | Reported for information |

The SPF lookup count follows every `include:` and `redirect=` the way receivers do, which is the check most online tools skip and the most common reason a long-working SPF record suddenly fails after adding one more email service.

DMARC is looked up at the domain and then at its parent domains, so `mail.example.com` shows the policy it inherits from `example.com`.

## Command line

```bash
npx github:tanveerjafri/email-dns-check example.com
npx github:tanveerjafri/email-dns-check example.com example.org --json
npx github:tanveerjafri/email-dns-check example.com --selector s1,mykey   # your DKIM selector
npx github:tanveerjafri/email-dns-check example.com --strict              # exit 1 on warnings too
```

Find your DKIM selector in any email you sent: open the original message and look for `s=` in the `DKIM-Signature` header.

Exit codes: `0` all good, `1` something failed (or warned, with `--strict`), `2` bad usage.

## GitHub Action

Check your domains every Monday and get a red build when someone breaks SPF:

```yaml
name: Email DNS
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: tanveerjafri/email-dns-check@v1
        with:
          domains: |
            example.com
            example.org
          selectors: google
          fail-on: fail   # or warn, or never
```

The results appear as a table in the job summary, with each failure and warning also shown as an annotation. The step sets an output `status` of `pass`, `warn` or `fail`.

| Input | Default | Meaning |
|---|---|---|
| `domains` | required | Domains, separated by commas, spaces or new lines |
| `selectors` | empty | Extra DKIM selectors to check |
| `fail-on` | `fail` | Fail the step on `fail`, on `warn`, or `never` |

## Use it in code

Install it from GitHub with `npm install github:tanveerjafri/email-dns-check`, then:

```js
const { checkDomain } = require('email-dns-check');

const report = await checkDomain('example.com', { selectors: ['google'] });
console.log(report.status); // pass, warn or fail
```

## Develop

```bash
npm test
```

Tests use a fake resolver, so they run without network access.

## Related

- [Jafri Email Inspector](https://wordpress.org/plugins/jafri-email-inspector/): a free WordPress plugin that finds why WordPress emails don't arrive, including these DNS checks, right in the dashboard.

## License

MIT. See [LICENSE](LICENSE).

## Author

Built by [Tanveer Jafri](https://tanveerjafri.com), WordPress developer and author of Jafri Email Inspector. Emails still landing in spam? [Get in touch](https://tanveerjafri.com/contact/).
