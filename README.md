# VoIP SIP Security Auditor

Offline security audit of Asterisk / FreePBX-style SIP configuration
**you own** — `sip.conf`, `pjsip.conf`, plus optional `extensions.conf`,
`voicemail.conf`, `manager.conf`, `http.conf` and `rtp.conf` snippets
pasted together. Paste it, upload it, or point the CLI at it — the tool
reads the text locally and reports risky settings with a score, an
explanation, redacted evidence (with line numbers), and a concrete fix
for every finding.

> ⚠️ **Offline only.** This tool never connects to a PBX, a SIP server or
> any network, never sends SIP traffic, and needs no credentials. Only
> audit configuration you own or have written permission to test. Secret
> values (`secret=`, `password=`, voicemail PINs, register-string
> passwords) are redacted from all evidence, and your raw config is never
> stored — only a summary and the findings are kept in the local SQLite
> history. Defensive hardening only.

## Why

Exposed SIP is a classic toll-fraud route: `allowguest=yes`, extension
numbers used as secrets, clear-text UDP, phones landing in `from-trunk`,
and open dialplan patterns let strangers place paid calls through your
PBX. This auditor checks the settings that matter before that happens.

## What it checks

- **Guest / anonymous access** — `allowguest=yes` or unset, `[anonymous]`
  sections, `allow_unauthenticated`, unauthenticated OPTIONS/MESSAGE.
- **Authentication behaviour** — `alwaysauthreject=no`/unset (extension
  enumeration), `insecure=very/invite/port`, `type=friend`,
  `promiscredir`, `allowoverlap`, `trustrpid`, `videosupport`.
- **Transport & TLS** — UDP-only signalling, UDP left on next to TLS, no
  TLS transport, old `tlsmethod` (SSLv2/3, TLS 1.0/1.1), missing
  certificate files, `tlsverifyclient`/`verify_client=no`.
- **Media encryption** — `encryption=no`/`media_encryption` missing,
  optimistic SRTP, short SRTP tags, `dtls_verify=no`, WebRTC without DTLS.
- **Secrets** — peers/endpoints with no secret, empty secrets, well-known
  weak secrets, secret = extension, digits-only, too short (<8/<12/<16),
  reused secrets, truncated `md5secret`, weak trunk register secrets.
- **Network ACLs** — `permit`/`match` of `0.0.0.0/0`, very broad ACLs,
  `permit` without `deny` first, peers with no permit/identify ACL.
- **Contexts** — phones in `default`/`from-trunk`/`from-pstn`, trusted
  `[general]` context, peers with no explicit context.
- **NAT** — legacy `nat=yes`, NAT without `externip`/`localnet`, global
  `force_rport`/`rewrite_contact`/`rtp_symmetric`.
- **Registration & qualify** — very long `defaultexpiry`/`maxexpiry`/
  `maximum_expiration`, tiny `minexpiry`, `qualify=no`,
  `qualify_frequency=0`, `max_contacts` too high, `remove_existing=no`.
- **DTMF & codecs** — `dtmfmode=inband`/`auto`, `allow=all`, codecs
  without `disallow=all`, no codec allow-list, risky/video codecs.
- **Transfers & limits** — `allowtransfer=yes`, `blindxfer`/`atxfer`
  features, no call limits, `call-limit=0`, `rtptimeout=0`/missing,
  huge media-stream counts, `directmedia`/`canreinvite=yes`.
- **Exposure & fingerprinting** — bind `0.0.0.0`, default port 5060,
  default `useragent`/`realm`, `srvlookup=yes`, `pedantic=no`.
- **Voicemail** — weak PINs (1234…), PIN = extension, PINs under 6
  digits, `attach=yes`, huge `maxmsg`.
- **Manager / HTTP / RTP** — AMI bound to all interfaces, manager
  `all`/`system`/`command` permissions, `webenabled=yes`, HTTP without
  TLS, very wide RTP port ranges.
- **Dialplan** — `DISA()`, open `_X.`/`_.` patterns dialling `${EXTEN}`,
  international patterns without `Authenticate()`, `System()`/`AGI()`,
  `Transfer()`, public contexts including internal contexts, outbound
  `Dial()` with no absolute timeout, unsafe `#include` paths.
- **Brute-force protection** — no fail2ban mention, no firewall mention.

## Scoring

Start at 100. Each finding deducts by severity:
**critical −25, high −15, medium −8, low −3, info −0** (floor 0).
Grades: **A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40**.

Demo configs included: **good** (100/A, no findings), **mixed** (63/C),
**bad** (0/F, an exposed PBX). Demo secrets/PINs are fake.

## Quick start

```bash
pip install -r requirements.txt
python app.py            # web UI on http://127.0.0.1:3131
```

Then paste/upload your config, or click a demo. Every audit is saved to
the local history (`sip_audits.db`, summaries only) and can be downloaded
as a Markdown report.

## CLI

```bash
python cli.py --list-demos
python cli.py --demo good
python cli.py --file /etc/asterisk/sip.conf --name "office PBX" --out report.md
python cli.py --list          # saved audits
python cli.py --demo bad --no-save
```

## Project layout

| File | Purpose |
|---|---|
| `checker.py` | Parser + all checks, scoring, secret redaction |
| `demo_data.py` | good / mixed / bad demo configs |
| `app.py` | Flask web UI (port **3131**) |
| `cli.py` | Command-line interface |
| `db.py` | SQLite history (summary + findings only, no raw config/secrets) |
| `report.py` | Markdown report export |
| `templates/`, `static/` | Web UI templates, CSS, signature |
| `tests/` | pytest suite |

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Notes & limits

- This is a tolerant INI/dialplan reader, not a full Asterisk parser;
  `#include`d files are flagged so you audit them too.
- It checks configuration text only. It cannot see firewall rules,
  fail2ban jails, file permissions, or provider-side limits — check
  those too (config files with secrets should be `600`, owned by the
  asterisk user; ask your provider for spend/channel caps as a backstop).
- A clean score is not a guarantee: keep Asterisk/FreePBX patched, use
  TLS + SRTP where phones support it, and prefer VPN/LAN-only SIP.

## License

MIT — see [LICENSE](LICENSE).

BY: KADIM Mohamed
