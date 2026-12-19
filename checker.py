"""Offline VoIP / SIP configuration security auditor.

Audits Asterisk / FreePBX-style configuration text that you own
(``sip.conf``, ``pjsip.conf``, plus optional ``extensions.conf``,
``voicemail.conf``, ``manager.conf``, ``http.conf`` and ``rtp.conf``
snippets pasted together). It NEVER connects to a PBX, a SIP server or
any network, never sends SIP traffic and needs no credentials: analysis
is purely local, on the text you provide, using only the Python
standard library (a tolerant INI/dialplan reader, not a full parser).

Defensive hardening only: findings explain how to close guest access,
weak secrets, clear-text signalling/media and exposed dialplan contexts
on your own system. Secret values (``secret=``, ``password=``, voicemail
PINs, register-string passwords) are redacted from every finding's
evidence, and the raw config is never stored by this tool -- only a
summary and the findings.
"""
import ipaddress
import re

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

WEAK_SECRETS = {
    "password", "passw0rd", "p@ssw0rd", "123456", "12345678", "123456789",
    "1234567890", "1234", "0000", "1111", "qwerty", "letmein", "admin",
    "administrator", "root", "changeme", "default", "secret", "test",
    "demo", "welcome", "asterisk", "freepbx", "sip", "voip", "phone",
    "extension", "user", "guest", "anonymous", "trunk", "pbx", "abc123",
    "iloveyou", "monkey", "dragon", "football", "sunshine", "princess",
    "manager", "operator", "support", "cisco", "yealink", "grandstream",
    "polycom", "snom", "12345", "54321", "987654321", "112233", "121212",
}
WEAK_PINS = {"1234", "0000", "1111", "2222", "3333", "4444", "5555", "6666",
             "7777", "8888", "9999", "12345", "123456", "000000", "654321",
             "1212", "2580", "0852", "4321"}
# Contexts a phone/endpoint must never land in: they trust the caller.
TRUSTED_CONTEXTS = {"default", "from-trunk", "from-pstn", "from-sip-external",
                    "trunk", "pstn", "incoming", "from-provider"}
RISKY_CODECS = {"gsm", "ilbc", "speex", "lpc10", "adpcm", "g726", "g723",
                "h261", "h263", "h264", "vp8", "vp9", "jpeg", "png"}
GOOD_CODECS = {"ulaw", "alaw", "g722", "opus", "g729", "g726aal2", "slin",
               "slin16", "slin24", "slin32", "slin44", "slin48", "amr", "amrwb"}
SECRET_KEYS = {"secret", "password", "md5secret", "auth", "register",
               "remotesecret", "manager-secret"}


def redact(text):
    """Redact secret values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(r"(?i)\b(secret|password|md5secret|remotesecret|auth|pin)"
                 r"\s*=\s*\S+", r"\1=[REDACTED]", out)
    # register => user:pass@host/...  and  user:pass:authuser@host
    out = re.sub(r"(?i)(register\s*=>\s*[^:\s]+:)[^@\s]+(@)",
                 r"\1[REDACTED]\2", out)
    # voicemail: 1001 => 1234,Name,...
    out = re.sub(r"(\b\d+\s*=>\s*)\d{3,}", r"\1[REDACTED]", out)
    out = re.sub(r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token)"
                 r"\b\s*[:=]\s*\S+", r"\1=[REDACTED]", out)
    return " ".join(out.split())[:220]


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


# --------------------------------------------------------------------- parser
def parse_config(text):
    """Parse Asterisk-style config text into sections + entries.

    Returns a dict: ``sections`` (name -> list of section dicts, a name may
    repeat when several files are pasted together), ``entries`` (flat list),
    ``includes`` and ``raw_lower``. Each entry: section, key (lowercase),
    value, line (1-based), raw. Comments (``;`` / ``#``) and blank lines are
    skipped, except ``#include`` lines which are recorded. Template
    sections (``[name](!)``) and inheriting sections (``[name](tpl)``) keep
    their base name; ``is_template`` marks templates.
    """
    sections = {}
    entries = []
    includes = []
    current = None
    current_is_template = False
    for lineno, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("#include") or low.startswith("#tryinclude"):
            includes.append({"value": line.split(None, 1)[-1].strip(),
                             "line": lineno, "raw": line})
            continue
        if line.startswith(";") or line.startswith("#"):
            continue
        # Strip a trailing inline comment (" ; ...") outside quotes.
        if " ;" in line and line.count('"') % 2 == 0:
            line = line.split(" ;", 1)[0].rstrip()
        m = re.match(r"^\[([^\]]+)\]\s*(?:\(([^)]*)\))?\s*$", line)
        if m:
            current = m.group(1).strip()
            suffix = (m.group(2) or "").strip()
            current_is_template = suffix == "!"
            sec = {"name": current, "is_template": current_is_template,
                   "inherits": "" if current_is_template else suffix,
                   "line": lineno, "entries": []}
            sections.setdefault(current.lower(), []).append(sec)
            continue
        if "=>" in line:
            key, value = line.split("=>", 1)
        elif "=" in line:
            key, value = line.split("=", 1)
        else:
            # Bare directive / dialplan fragment: keep as a key with no value.
            key, value = line, ""
        entry = {"section": current or "", "is_template": current_is_template,
                 "key": key.strip().lower(), "value": value.strip(),
                 "line": lineno, "raw": line}
        entries.append(entry)
        if current is not None:
            sections[current.lower()][-1]["entries"].append(entry)
    return {"sections": sections, "entries": entries, "includes": includes,
            "raw_lower": (text or "").lower()}


def _yes(value):
    return str(value).strip().lower() in ("yes", "true", "1", "on", "y")


def _no(value):
    return str(value).strip().lower() in ("no", "false", "0", "off", "n", "never")


def _to_int(value, default=None):
    try:
        return int(str(value).strip().split()[0])
    except (TypeError, ValueError, IndexError):
        return default


def _entries(parsed, key, section=None):
    return [e for e in parsed["entries"] if e["key"] == key
            and (section is None or e["section"].lower() == section)]


def _values(parsed, key, section=None):
    return [e["value"] for e in _entries(parsed, key, section)]


def _general(parsed, key):
    """Last value of key in any [general] section, or None."""
    found = _entries(parsed, key, "general")
    return found[-1]["value"] if found else None


def _general_entry(parsed, key):
    found = _entries(parsed, key, "general")
    return found[-1] if found else None


def _section_map(sec):
    """key -> list of values inside one section (last wins for scalars)."""
    out = {}
    for e in sec["entries"]:
        out.setdefault(e["key"], []).append(e["value"])
    return out


def _peer_sections(parsed):
    """Non-general, non-template sections that look like peers/endpoints/auths."""
    peers = []
    for name, secs in parsed["sections"].items():
        if name in ("general", "authentication", "anonymous"):
            continue
        for sec in secs:
            if sec["is_template"]:
                continue
            keys = {e["key"] for e in sec["entries"]}
            # Dialplan/voicemail contexts hold exten/include/number keys only.
            if keys and keys <= {"exten", "include", "same", "hint", "ignorepat",
                                 "switch"}:
                continue
            if all(k.isdigit() for k in keys if k):
                continue  # voicemail context: keys are mailbox numbers
            peers.append(sec)
    return peers


def _secret_problems(secret, section_name=""):
    """Return list of (severity, label) problems for a SIP secret/password."""
    problems = []
    if not secret:
        return problems
    low = secret.lower()
    if low in WEAK_SECRETS:
        problems.append(("critical", "is a well-known weak secret"))
    elif section_name and low == section_name.lower():
        problems.append(("critical", "is the same as the extension/username"))
    elif secret.isdigit():
        problems.append(("high", "is digits only"))
    elif re.fullmatch(r"(.)\1+", secret) or len(set(secret)) <= 3 and len(secret) >= 8:
        problems.append(("high", "repeats very few characters"))
    elif low in ("1234567890abcdef", "abcdef123456") or \
            re.fullmatch(r"(0123456789|1234567890|abcdefghij|qwertyuiop).*", low):
        problems.append(("high", "is a simple sequence"))
    if len(secret) < 8:
        problems.append(("critical", "is shorter than 8 characters"))
    elif len(secret) < 12:
        problems.append(("high", "is shorter than 12 characters"))
    elif len(secret) < 16:
        problems.append(("medium", "is shorter than the recommended 16+ characters"))
    return problems


def _is_open_acl(value):
    v = value.strip().lower().replace(" ", "")
    return v in ("0.0.0.0/0.0.0.0", "0.0.0.0/0", "::/0", "0.0.0.0", "any",
                 "all", "*")


def _acl_prefixlen(value):
    """Prefix length of an ACL/match value, or None if not a CIDR/IP."""
    v = value.strip().split(",")[0].strip()
    try:
        return ipaddress.ip_network(v, strict=False).prefixlen
    except ValueError:
        return None


_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def _is_private_or_local(value):
    # Explicit ranges: ip.is_private also covers documentation ranges
    # (192.0.2.0/24 etc.) which demos use as public provider addresses.
    v = value.strip().split("/")[0].strip().strip("[]")
    if ":" in v and v.count(":") == 1:
        v = v.split(":")[0]
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS
               if ip.version == net.version)


# --------------------------------------------------------------------- audit
def audit_text(text, name="My SIP config"):
    """Audit SIP/PBX config text. Raises ValueError on empty input."""
    if not text or not text.strip():
        raise ValueError("empty input: paste your sip.conf / pjsip.conf text")
    parsed = parse_config(text)
    if not parsed["entries"] and not parsed["sections"]:
        raise ValueError("no configuration found: paste sip.conf / pjsip.conf "
                         "text with [sections] and key=value lines")
    findings = []
    seen = set()

    def add(fid, severity, title, evidence, why, fix):
        if fid in seen:
            return
        seen.add(fid)
        findings.append({"id": fid, "severity": severity, "title": title,
                         "evidence": redact(evidence) or "not set",
                         "why": why, "fix": fix})

    def ev(entry, extra=""):
        base = f"line {entry['line']}: [{entry['section']}] {entry['raw']}"
        return base + (f" ({extra})" if extra else "")

    raw = parsed["raw_lower"]
    peers = _peer_sections(parsed)
    peer_maps = [(s, _section_map(s)) for s in peers]
    general_maps = [_section_map(s)
                    for s in parsed["sections"].get("general", [])]

    def gval(key):
        return _general(parsed, key)

    def gentry(key):
        return _general_entry(parsed, key)

    # ------------------------------------------------ guest / anonymous access
    allowguest = gval("allowguest")
    if allowguest is not None and _yes(allowguest):
        add("allowguest-yes", "critical", "Guest SIP calls are allowed (allowguest=yes)",
            ev(gentry("allowguest")),
            "Unauthenticated callers can place calls through your PBX, the "
            "classic route to toll fraud and anonymous abuse.",
            "Set allowguest=no in [general] (sip.conf) and do not create an "
            "anonymous endpoint in pjsip.conf.")
    elif allowguest is None and "allowguest" not in raw:
        add("allowguest-missing", "medium", "allowguest is not set explicitly",
            "[general] has no allowguest line",
            "chan_sip historically defaults to allowing guest calls, so "
            "leaving it unset can silently accept unauthenticated callers.",
            "Set allowguest=no in [general] so the safe choice is explicit.")
    if "anonymous" in parsed["sections"]:
        sec = parsed["sections"]["anonymous"][0]
        add("anonymous-section", "critical", "An [anonymous] section accepts unauthenticated calls",
            f"line {sec['line']}: [anonymous]",
            "An anonymous peer/endpoint lets anyone who can reach the PBX "
            "call without a secret.",
            "Remove the [anonymous] section unless it is locked to a "
            "restricted context with no outbound routes.")
    if "allow_unauthenticated" in raw or "allow_unauthenticated_options" in raw:
        for e in parsed["entries"]:
            if e["key"].startswith("allow_unauthenticated") and _yes(e["value"]):
                add("allow-unauthenticated", "critical",
                    "Unauthenticated SIP requests are allowed",
                    ev(e),
                    "Accepting requests without authentication lets strangers "
                    "use your PBX as if they were a phone.",
                    "Remove allow_unauthenticated (or set it to no) and "
                    "require an auth section on every endpoint.")
                break

    # ------------------------------------------------ auth behaviour
    aar = gval("alwaysauthreject")
    if aar is not None and _no(aar):
        add("alwaysauthreject-no", "high", "alwaysauthreject=no leaks which extensions exist",
            ev(gentry("alwaysauthreject")),
            "Different replies for real and fake extensions let attackers "
            "enumerate valid extensions before guessing secrets.",
            "Set alwaysauthreject=yes in [general].")
    elif aar is None and "alwaysauthreject" not in raw:
        add("alwaysauthreject-missing", "medium", "alwaysauthreject is not set",
            "[general] has no alwaysauthreject line",
            "Without it, replies can reveal which extensions exist, which "
            "helps extension enumeration.",
            "Set alwaysauthreject=yes in [general].")
    for key, fid, title in (
            ("auth_options_requests", "auth-options-off",
             "OPTIONS requests are not authenticated"),
            ("auth_message_requests", "auth-message-off",
             "MESSAGE requests are not authenticated")):
        v = gval(key)
        if v is not None and _no(v):
            add(fid, "low", title, ev(gentry(key)),
                "Unauthenticated requests help fingerprinting and probing.",
                f"Set {key}=yes unless a device you own truly needs it off.")

    # ------------------------------------------------ transport / TLS
    transports = []
    for e in _entries(parsed, "transport"):
        transports += [t.strip().lower() for t in e["value"].split(",") if t.strip()]
    protocols = [v.strip().lower() for v in _values(parsed, "protocol")]
    tlsenable = gval("tlsenable")
    tls_on = (tlsenable is not None and _yes(tlsenable)) or "tls" in transports \
        or "tls" in protocols or "wss" in transports
    udp_on = "udp" in transports or "udp" in protocols
    if udp_on and not tls_on:
        e = next((x for x in parsed["entries"]
                  if x["key"] in ("transport", "protocol")
                  and "udp" in x["value"].lower()), None)
        add("transport-udp-only", "high", "SIP signalling is UDP only (clear text)",
            ev(e) if e else "transport=udp",
            "UDP SIP is unencrypted: usernames, call metadata and digest "
            "challenges can be captured on the network path.",
            "Offer TLS transport (transport=tls / protocol=tls on port 5061) "
            "with a valid certificate, and disable UDP where phones allow it.")
    elif udp_on and tls_on:
        add("transport-udp-also", "low", "Clear-text UDP transport is still enabled next to TLS",
            "UDP and TLS transports both present",
            "Phones or attackers can still fall back to unencrypted UDP.",
            "Disable the UDP transport once all your phones use TLS.")
    elif not tls_on:
        add("tls-missing", "medium", "No TLS SIP transport is configured",
            "no tlsenable=yes, transport=tls or protocol=tls found",
            "Without TLS, SIP signalling crosses the network in clear text.",
            "Enable TLS (tlsenable=yes with tlscertfile/tlsprivatekey, or a "
            "pjsip transport with protocol=tls) and use it on your phones.")
    if tls_on:
        for key in ("tlsmethod", "method", "ssl_method"):
            for e in _entries(parsed, key):
                v = e["value"].strip().lower()
                if v in ("sslv2", "sslv3", "tlsv1", "tlsv1_0", "tlsv1_1",
                          "tls1", "tls1.0", "tls1.1"):
                    add("tls-old-version", "high", f"Old TLS/SSL method configured ({v})",
                        ev(e),
                        "SSLv2/SSLv3/TLS 1.0/1.1 are broken or deprecated and "
                        "can be downgraded.",
                        "Use tlsv1_2 (or newer) only: tlsmethod=tlsv1_2.")
        cert_keys = ("tlscertfile", "cert_file", "tlscafile", "ca_list_file")
        if not any(k in raw for k in cert_keys):
            add("tls-cert-missing", "medium", "TLS is on but no certificate file is configured",
                "no tlscertfile / cert_file found",
                "TLS without a proper certificate cannot authenticate the "
                "server, so phones cannot verify they reached your PBX.",
                "Set tlscertfile/tlsprivatekey (or cert_file/priv_key_file) "
                "to a valid certificate for your PBX hostname.")
        for key in ("tlsverifyclient", "verify_client", "verify_server"):
            for e in _entries(parsed, key):
                if _no(e["value"]):
                    add("tls-verify-off", "medium", f"TLS peer verification is off ({key}=no)",
                        ev(e),
                        "Without verification, a man-in-the-middle can present "
                        "any certificate.",
                        f"Set {key}=yes and distribute your CA to your phones.")
        for e in _entries(parsed, "tlsclientmethod"):
            if e["value"].strip().lower() in ("sslv2", "sslv3", "tlsv1"):
                add("tls-client-old", "medium", "Old TLS client method for outbound trunks",
                    ev(e), "Old TLS versions weaken trunk signalling security.",
                    "Set tlsclientmethod=tlsv1_2.")

    # ------------------------------------------------ media encryption (SRTP)
    enc_values = []
    for key in ("media_encryption", "encryption", "srtpcapable"):
        enc_values += [(key, e) for e in _entries(parsed, key)]
    enc_on = any(e["value"].strip().lower() in ("sdes", "dtls", "yes", "true")
                 for _, e in enc_values)
    enc_off = [(k, e) for k, e in enc_values if _no(e["value"])]
    if enc_off and not enc_on:
        add("srtp-off", "high", "Media encryption is disabled (encryption=no)",
            ev(enc_off[0][1]),
            "RTP audio is clear text and can be listened to on the path.",
            "Set media_encryption=sdes (or dtls for WebRTC) / encryption=yes "
            "on endpoints and peers, with TLS signalling.")
    elif not enc_values:
        add("srtp-missing", "medium", "No SRTP media encryption is configured",
            "no media_encryption / encryption line found",
            "By default RTP audio is unencrypted and can be captured.",
            "Set media_encryption=sdes on pjsip endpoints (encryption=yes "
            "in sip.conf) and enable SRTP on your phones.")
    for key in ("media_encryption_optimistic", "srtp_tag_32"):
        for e in _entries(parsed, key):
            if _yes(e["value"]):
                add(f"{key.replace('_', '-')}-yes", "low",
                    f"Weaker SRTP option enabled ({key}=yes)", ev(e),
                    "Optimistic/short-tag SRTP can fall back to weaker or "
                    "clear media.",
                    f"Set {key}=no unless a device you own requires it.")
    for e in _entries(parsed, "dtls_verify"):
        if _no(e["value"]):
            add("dtls-verify-no", "medium", "DTLS-SRTP fingerprint verification is off",
                ev(e),
                "Unverified DTLS lets a man-in-the-middle terminate your "
                "encrypted media.",
                "Set dtls_verify=fingerprint (or yes) on WebRTC endpoints.")
    for sec, m in peer_maps:
        if _yes(m.get("webrtc", ["no"])[-1]) and \
                m.get("media_encryption", [""])[-1].strip().lower() not in ("dtls",):
            add("webrtc-without-dtls", "medium",
                "WebRTC endpoint without DTLS media encryption",
                f"[{sec['name']}] webrtc=yes",
                "WebRTC media must use DTLS-SRTP; without it calls may fail "
                "open or stay unencrypted.",
                "Set media_encryption=dtls and dtls_verify=fingerprint on "
                "WebRTC endpoints.")
            break

    # ------------------------------------------------ secrets / passwords
    secret_entries = []
    for key in ("secret", "password", "remotesecret"):
        secret_entries += _entries(parsed, key)
    no_secret_peers, weak, short, digits, equals_name = [], [], [], [], []
    seen_secrets = {}
    duplicate_secrets = []
    for sec, m in peer_maps:
        stype = (m.get("type", [""])[-1] or "").strip().lower()
        is_auth = stype == "auth"
        is_endpoint = stype == "endpoint"
        host = (m.get("host", [""])[-1] or "").strip().lower()
        has_secret = any(k in m and m[k][-1].strip()
                         for k in ("secret", "password", "md5secret"))
        has_auth_ref = bool(m.get("auth") or m.get("outbound_auth"))
        if is_endpoint:
            if not has_auth_ref and not has_secret:
                no_secret_peers.append(sec)
            continue
        if stype in ("aor", "transport", "identify", "acl", "registration",
                     "contact", "phoneprov", "global", "system"):
            continue
        if "read" in m or "write" in m:
            continue  # manager.conf user, not a SIP peer
        if not has_secret:
            # Static-IP trunks may authenticate by IP + ACL instead.
            if host and host != "dynamic" and (m.get("permit") or m.get("match")):
                continue
            no_secret_peers.append(sec)
    for e in secret_entries:
        secret = e["value"].strip().strip('"').strip("'")
        if not secret:
            add("secret-empty", "critical", "An empty SIP secret is configured",
                ev(e),
                "An empty secret means no authentication at all for that peer.",
                "Set a long random secret (16+ characters) for every peer.")
            continue
        for severity, label in _secret_problems(secret, e["section"]):
            bucket = {"is a well-known weak secret": weak,
                      "is the same as the extension/username": equals_name,
                      "is digits only": digits}.get(label)
            if bucket is not None:
                bucket.append(e)
            elif "shorter" in label:
                short.append((severity, e, label))
            else:
                weak.append(e)
        if secret in seen_secrets and seen_secrets[secret] != e["section"]:
            duplicate_secrets.append(e)
        seen_secrets.setdefault(secret, e["section"])
    if no_secret_peers:
        names = ", ".join(s["name"] for s in no_secret_peers[:5])
        add("peer-no-secret", "critical",
            f"{len(no_secret_peers)} peer(s)/endpoint(s) have no secret",
            f"sections without secret/password/auth: {names}",
            "A peer with no secret can be registered or used by anyone who "
            "can reach the PBX.",
            "Give every peer/endpoint a long random secret (auth section in "
            "pjsip.conf) or lock it to a static IP with permit/identify ACLs.")
    if weak:
        add("secret-weak", "critical", "A well-known / guessable SIP secret is used",
            ev(weak[0], f"{len(weak)} weak secret(s)"),
            "Attackers try dictionary secrets first; one guessed extension "
            "is enough for toll fraud.",
            "Replace with a random 16+ character secret per extension; never "
            "reuse the extension number, name or a dictionary word.")
    if equals_name:
        add("secret-equals-extension", "critical",
            "SIP secret equals the extension/username", ev(equals_name[0]),
            "Extension-as-secret is the first guess in every SIP scan.",
            "Use a random secret that is unrelated to the extension number.")
    if digits:
        add("secret-digits-only", "high", "A SIP secret is digits only",
            ev(digits[0], f"{len(digits)} digits-only secret(s)"),
            "Numeric secrets have a tiny search space and are brute-forced "
            "quickly.",
            "Use a random secret with letters, digits and symbols, 16+ long.")
    if short:
        severity = "critical" if any(s == "critical" for s, _, _ in short) else \
            ("high" if any(s == "high" for s, _, _ in short) else "medium")
        add("secret-short", severity, "A SIP secret is too short",
            ev(short[0][1], short[0][2]),
            "Short secrets fall to online guessing, especially without "
            "rate limiting.",
            "Use 16+ random characters per extension (20+ for trunks).")
    if duplicate_secrets:
        add("secret-duplicated", "medium",
            "The same SIP secret is reused on multiple peers",
            ev(duplicate_secrets[0]),
            "One leaked phone then compromises several extensions.",
            "Give every phone/extension its own unique random secret.")
    for e in _entries(parsed, "md5secret"):
        if e["value"].strip() and len(e["value"].strip()) < 32:
            add("md5secret-short", "medium", "md5secret value looks truncated",
                ev(e), "A short md5secret will not match a real MD5 hash and "
                "may break or weaken authentication.",
                "Use a full MD5 hash or, better, a long plain secret over TLS.")
    # username == extension is normal in FreePBX; only flag with weak secret.
    for sec, m in peer_maps:
        user = (m.get("username", [""])[-1] or "").strip()
        if user and user == sec["name"] and (weak or short or digits):
            add("username-equals-extension", "low",
                "Auth username equals the extension number",
                f"[{sec['name']}] username={user}",
                "Predictable usernames plus weak secrets make guessing easy.",
                "Where your phones allow it, use a non-obvious auth username "
                "and always a long random secret.")
            break

    # ------------------------------------------------ ACLs: permit/deny, identify, acl
    open_acl, broad_acl, permit_no_deny, no_acl_peers = [], [], [], []
    for sec, m in peer_maps:
        stype = (m.get("type", [""])[-1] or "").strip().lower()
        permits = m.get("permit", [])
        denies = m.get("deny", [])
        matches = m.get("match", [])
        for v in permits + matches:
            for part in v.split(","):
                if _is_open_acl(part):
                    open_acl.append((sec, part.strip()))
                else:
                    plen = _acl_prefixlen(part)
                    if plen is not None and plen <= 8 and \
                            not _is_private_or_local(part):
                        broad_acl.append((sec, part.strip()))
        if permits and not denies and stype != "acl":
            permit_no_deny.append(sec)
        if stype in ("friend", "peer", "user", "endpoint", "") and \
                sec["name"].lower() not in ("general",):
            host = (m.get("host", [""])[-1] or "").strip().lower()
            if not permits and not matches and not m.get("acl") and \
                    "read" not in m and host in ("dynamic", ""):
                # Endpoints rely on auth; still note missing network ACL.
                no_acl_peers.append(sec)
    if open_acl:
        add("acl-open", "critical", "An ACL permits the whole Internet (0.0.0.0/0)",
            f"[{open_acl[0][0]['name']}] permit/match={open_acl[0][1]}",
            "An open permit/identify match trusts every source address.",
            "Restrict permit/match to your LAN/VPN or provider subnet, with "
            "deny=0.0.0.0/0.0.0.0 first in sip.conf.")
    if broad_acl:
        add("acl-broad", "medium", "An ACL permits a very broad network",
            f"[{broad_acl[0][0]['name']}] permit/match={broad_acl[0][1]}",
            "A /8 or wider permit trusts far more hosts than your phones.",
            "Narrow permit/match to the smallest subnet that covers your "
            "phones or provider.")
    if permit_no_deny:
        add("permit-without-deny", "medium",
            "permit= is set without a deny= rule first",
            f"[{permit_no_deny[0]['name']}] has permit but no deny",
            "In chan_sip, without deny=0.0.0.0/0.0.0.0 the permit list may "
            "not restrict sources the way you expect.",
            "Add deny=0.0.0.0/0.0.0.0 before permit=<your subnet>.")
    if no_acl_peers and peers:
        names = ", ".join(s["name"] for s in no_acl_peers[:5])
        add("peer-no-acl", "medium",
            f"{len(no_acl_peers)} peer(s) have no permit/identify network ACL",
            f"no permit/match on: {names}",
            "Without a network ACL, a stolen/guessed secret works from "
            "anywhere on the Internet.",
            "Add deny/permit (sip.conf) or an identify/acl match (pjsip.conf) "
            "limiting each peer to your LAN/VPN/provider addresses.")

    # ------------------------------------------------ contexts / exposure
    exposed_contexts, missing_context = [], []
    for sec, m in peer_maps:
        stype = (m.get("type", [""])[-1] or "").strip().lower()
        if stype in ("auth", "aor", "transport", "identify", "acl",
                     "registration", "global", "system"):
            continue
        if "read" in m or "write" in m:
            continue  # manager.conf user
        ctx = (m.get("context", [""])[-1] or "").strip().lower()
        is_trunk = "trunk" in sec["name"].lower() or \
            ctx in ("from-trunk", "from-pstn") and "trunk" in sec["name"].lower()
        if ctx in TRUSTED_CONTEXTS and not is_trunk:
            exposed_contexts.append((sec, ctx))
        elif not ctx and stype in ("friend", "peer", "user", "endpoint", ""):
            missing_context.append(sec)
    gctx = gval("context")
    if gctx and gctx.strip().lower() in TRUSTED_CONTEXTS:
        add("general-context-trusted", "high",
            f"[general] context={gctx.strip()} trusts unauthenticated callers",
            ev(gentry("context")),
            "The general context is where guest/unknown callers land; a "
            "trusted context there can reach outbound routes.",
            "Point [general] context to a locked-down context with no "
            "outbound dialling (e.g. public-restricted).")
    if exposed_contexts:
        sec, ctx = exposed_contexts[0]
        add("peer-trusted-context", "critical",
            f"A phone/peer lands in a trusted context ({ctx})",
            f"[{sec['name']}] context={ctx}",
            "from-trunk/default contexts are meant for trusted provider "
            "calls; a phone there can bypass internal dial restrictions.",
            "Put phones in from-internal (or your internal context) and keep "
            "from-trunk only on the provider trunk.")
    if missing_context:
        names = ", ".join(s["name"] for s in missing_context[:5])
        add("peer-no-context", "medium",
            f"{len(missing_context)} peer(s) have no explicit context",
            f"no context= on: {names}",
            "Peers without a context fall back to [general]/default, which "
            "may have more dialplan access than intended.",
            "Set context=from-internal (or a restricted context) on every peer.")

    # ------------------------------------------------ insecure / trust flags
    for e in _entries(parsed, "insecure"):
        v = e["value"].strip().lower()
        if v in ("very", "invite,port", "port,invite"):
            add("insecure-very", "critical", f"insecure={v} skips INVITE authentication",
                ev(e),
                "insecure=very/invite accepts calls from that peer without "
                "checking the secret.",
                "Remove insecure= (use insecure=no); authenticate trunks by "
                "secret and/or provider IP ACL instead.")
        elif v in ("invite", "port"):
            add("insecure-invite-port", "high", f"insecure={v} weakens peer authentication",
                ev(e),
                "Skipping INVITE/port checks makes spoofing that peer easier.",
                "Set insecure=no unless your provider truly requires it, and "
                "then lock the peer to the provider IP with permit=.")
    for key, fid, title, why, fix in (
            ("promiscredir", "promiscredir-yes",
             "promiscredir=yes follows redirects to arbitrary hosts",
             "Promiscuous redirects can send calls to attacker-chosen hosts.",
             "Set promiscredir=no."),
            ("allowoverlap", "allowoverlap-yes",
             "allowoverlap=yes enables overlap dialling",
             "Overlap dialling can leak digits and bypass dial patterns.",
             "Set allowoverlap=no unless a trunk you own requires it."),
            ("videosupport", "videosupport-yes",
             "videosupport=yes enables video codecs",
             "Video adds bandwidth and codec attack surface you may not need.",
             "Set videosupport=no if you do not use video phones."),
            ("trustrpid", "trustrpid-yes",
             "trustrpid=yes trusts remote caller ID",
             "Trusted remote-party ID makes caller-ID spoofing easier.",
             "Set trustrpid=no on peers you do not fully trust.")):
        for e in _entries(parsed, key):
            if _yes(e["value"]):
                add(fid, "low", title, ev(e), why, fix)
                break
    for sec, m in peer_maps:
        if (m.get("type", [""])[-1] or "").strip().lower() == "friend":
            add("type-friend", "medium", "type=friend peers accept both directions",
                f"[{sec['name']}] type=friend",
                "friend matches by username for inbound and outbound, which "
                "is easier to spoof than a peer locked by IP/secret.",
                "Prefer type=peer for phones/trunks (pjsip endpoints) where "
                "your setup allows it.")
            break
    for key in ("directmedia", "canreinvite"):
        for e in _entries(parsed, key):
            if _yes(e["value"]):
                add("directmedia-yes", "medium",
                    f"{key}=yes lets media bypass the PBX", ev(e),
                    "Direct media can bypass recording, SRTP policy and NAT "
                    "controls, and exposes phone IPs to each other.",
                    f"Set {key}=no (or nonat) so media stays anchored.")
                break

    # ------------------------------------------------ NAT / addressing
    nat_values = [(e, e["value"].strip().lower())
                  for e in _entries(parsed, "nat")]
    for e, v in nat_values:
        if v in ("yes", "true"):
            add("nat-yes-legacy", "low", "nat=yes uses legacy NAT handling",
                ev(e),
                "Legacy nat=yes enables rport/comedia broadly; explicit "
                "settings are safer and clearer.",
                "Use nat=force_rport,comedia for phones behind NAT, nat=no "
                "otherwise.")
            break
    has_nat = any(v not in ("no", "false", "") for _, v in nat_values) or \
        "force_rport" in raw or "rtp_symmetric" in raw
    if has_nat and not any(k in raw for k in ("externip", "externhost",
                                              "external_media_address",
                                              "external_signaling_address",
                                              "stunaddr")):
        add("nat-no-externip", "low",
            "NAT is enabled but no externip/externhost is set",
            "nat settings present, no externip/externhost/external_*_address",
            "Without the public address, SDP can advertise private IPs and "
            "calls get one-way/no audio, tempting unsafe workarounds.",
            "Set externip/externhost (or external_media_address) and "
            "localnet to your LAN ranges.")
    if has_nat and "localnet" not in raw and "local_net" not in raw:
        add("nat-no-localnet", "low", "NAT is enabled but localnet is not set",
            "no localnet / local_net line",
            "Without localnet the PBX cannot tell LAN phones from Internet "
            "phones, so NAT rewriting applies to the wrong calls.",
            "Set localnet=192.168.0.0/255.255.0.0 (your LAN) in [general].")
    for key in ("force_rport", "rewrite_contact", "rtp_symmetric"):
        for e in _entries(parsed, key):
            if _yes(e["value"]) and e["section"].lower() == "general":
                add("nat-rewrite-general", "low",
                    f"{key}=yes is applied globally", ev(e),
                    "Global contact/RTP rewriting can help spoofed sources "
                    "look like registered phones.",
                    f"Enable {key} only on endpoints behind NAT.")
                break

    # ------------------------------------------------ registration expiry / qualify
    for key, limit, fid, title in (
            ("defaultexpiry", 3600, "defaultexpiry-high",
             "defaultexpiry is very long"),
            ("maxexpiry", 7200, "maxexpiry-high", "maxexpiry is very long"),
            ("maximum_expiration", 7200, "maximum-expiration-high",
             "maximum_expiration is very long"),
            ("default_expiration", 3600, "default-expiration-high",
             "default_expiration is very long")):
        for e in _entries(parsed, key):
            v = _to_int(e["value"])
            if v is not None and v > limit:
                add(fid, "medium", title, ev(e),
                    "Very long registrations keep stale/hijacked contacts "
                    "alive for hours.",
                    f"Set {key} to {limit} or less (1800-3600 is typical).")
                break
    for key in ("minexpiry", "minimum_expiration"):
        for e in _entries(parsed, key):
            v = _to_int(e["value"])
            if v is not None and v < 60:
                add("minexpiry-low", "low", f"{key} is very short", ev(e),
                    "Tiny minimum expiry lets clients churn registrations "
                    "and load the PBX.",
                    f"Set {key} to at least 60 (300 is typical).")
                break
    for e in _entries(parsed, "qualify"):
        if _no(e["value"]):
            add("qualify-no", "low", "qualify=no disables peer reachability checks",
                ev(e),
                "Without qualify, dead/hijacked registrations look alive "
                "and NAT bindings expire silently.",
                "Set qualify=yes (qualifyfreq=60) for phones behind NAT.")
            break
    for e in _entries(parsed, "qualify_frequency"):
        if _to_int(e["value"]) == 0:
            add("qualify-frequency-zero", "low",
                "qualify_frequency=0 disables AOR qualify checks", ev(e),
                "Unqualified contacts can stay stale or hijacked unnoticed.",
                "Set qualify_frequency=60 on AORs for NAT phones.")
            break
    for e in _entries(parsed, "max_contacts"):
        v = _to_int(e["value"])
        if v is not None and v > 5:
            add("max-contacts-high", "medium", f"max_contacts={v} allows many registrations",
                ev(e),
                "Many contacts per extension let one stolen secret register "
                "from many places at once.",
                "Set max_contacts=1 (or 2) unless a user truly has many devices.")
            break
    for e in _entries(parsed, "remove_existing"):
        if _no(e["value"]):
            add("remove-existing-no", "low", "remove_existing=no keeps old contacts",
                ev(e),
                "Old contacts linger when a phone re-registers, so calls "
                "can ring stale devices.",
                "Set remove_existing=yes with max_contacts=1 for single phones.")
            break

    # ------------------------------------------------ DTMF / codecs
    for e in _entries(parsed, "dtmfmode"):
        v = e["value"].strip().lower()
        if v == "inband":
            add("dtmf-inband", "medium", "dtmfmode=inband sends DTMF in clear audio",
                ev(e),
                "In-band DTMF (including voicemail PINs) is audible in the "
                "RTP stream and unreliable with compressed codecs.",
                "Use dtmfmode=rfc2833 (or info) with SRTP/TLS.")
            break
        if v == "auto":
            add("dtmf-auto", "low", "dtmfmode=auto negotiates DTMF mode",
                ev(e),
                "Auto can fall back to in-band DTMF in clear audio.",
                "Pin dtmfmode=rfc2833 where your phones support it.")
            break
    allow_values = [v.strip().lower() for v in _values(parsed, "allow")]
    disallow_values = [v.strip().lower() for v in _values(parsed, "disallow")]
    codecs = []
    for v in allow_values:
        codecs += [c.strip() for c in v.split(",") if c.strip()]
    if "all" in codecs:
        add("codecs-allow-all", "medium", "allow=all enables every codec",
            "allow=all",
            "Every codec means extra transcoding load and codec attack "
            "surface, including video and low-quality codecs.",
            "Set disallow=all then allow only ulaw,alaw,g722 (and opus if used).")
    elif allow_values and not any(v == "all" for v in disallow_values):
        add("codecs-no-disallow-all", "low",
            "Codecs are allowed without disallow=all first",
            "allow= present, no disallow=all",
            "Without disallow=all, default codecs you did not choose stay on.",
            "Start with disallow=all, then allow the codecs you need.")
    elif not allow_values and peers:
        add("codecs-not-restricted", "low", "No codec allow-list is configured",
            "no allow= lines found",
            "Default codec sets may include codecs you do not need.",
            "Set disallow=all and allow=ulaw,alaw,g722 (opus if used).")
    risky = sorted(set(codecs) & RISKY_CODECS)
    if risky:
        add("codecs-risky", "low", f"Unneeded/risky codecs allowed: {', '.join(risky)}",
            f"allow includes {', '.join(risky)}",
            "Video and legacy codecs add bandwidth and decoder surface.",
            "Allow only the audio codecs your phones/trunks need.")

    # ------------------------------------------------ transfers / call limits
    for key in ("allowtransfer", "allow_transfer"):
        for e in _entries(parsed, key):
            if _yes(e["value"]):
                add("allowtransfer-yes", "medium",
                    "SIP transfers are allowed (allowtransfer=yes)", ev(e),
                    "Blind transfers can send callers to outbound/international "
                    "routes the original context could not dial.",
                    "Set allowtransfer=no unless transfers are required, and "
                    "restrict transfer contexts.")
                break
    if "blindxfer" in raw or "atxfer" in raw:
        for e in parsed["entries"]:
            if e["key"] in ("blindxfer", "atxfer") and \
                    e["value"].strip().lower() not in ("", "none", "disabled"):
                add("feature-transfer-enabled", "low",
                    f"In-call transfer feature is enabled ({e['key']})", ev(e),
                    "DTMF transfer features can move callers to routes they "
                    "could not dial directly.",
                    "Disable blindxfer/atxfer in features.conf if unused, or "
                    "restrict who can use them.")
                break
    has_call_limit = any(k in raw for k in ("call-limit", "call_limit",
                                            "outgoinglimit", "incominglimit",
                                            "maxcalls", "groupcount"))
    if peers and not has_call_limit:
        add("no-call-limit", "medium", "No call limits are configured",
            "no call-limit / outgoinglimit / maxcalls found",
            "Without limits, one compromised extension can open many "
            "simultaneous (paid) calls.",
            "Set call-limit per peer (e.g. call-limit=2) and a sane global "
            "maxcalls / trunk channel limit.")
    for e in _entries(parsed, "call-limit") + _entries(parsed, "call_limit"):
        if _to_int(e["value"]) == 0:
            add("call-limit-zero", "medium", "call-limit=0 means unlimited calls",
                ev(e),
                "Unlimited simultaneous calls multiply toll-fraud losses.",
                "Set a small call-limit per peer, e.g. call-limit=2.")
            break
    for key in ("rtptimeout", "rtp_timeout"):
        for e in _entries(parsed, key):
            if _to_int(e["value"]) == 0:
                add("rtptimeout-zero", "medium", f"{key}=0 disables RTP timeout",
                    ev(e),
                    "Channels with no media can hang forever, holding paid "
                    "trunk channels.",
                    f"Set {key}=60 (rtpholdtimeout=300).")
                break
    if peers and "rtptimeout" not in raw and "rtp_timeout" not in raw:
        add("rtptimeout-missing", "low", "No RTP timeout is configured",
            "no rtptimeout / rtp_timeout line",
            "Stuck channels can hold trunk lines and hide abuse.",
            "Set rtptimeout=60 and rtpholdtimeout=300 in [general].")
    for e in _entries(parsed, "max_audio_streams") + \
            _entries(parsed, "max_video_streams"):
        v = _to_int(e["value"])
        if v is not None and v > 5:
            add("max-streams-high", "low", f"{e['key']}={v} is very high",
                ev(e), "Many media streams per call waste bandwidth and "
                "transcoding.", f"Set {e['key']} to a small value (1-2).")
            break

    # ------------------------------------------------ bind / ports / fingerprinting
    for key in ("bindaddr", "udpbindaddr", "tcpbindaddr", "bind"):
        for e in _entries(parsed, key):
            v = e["value"].strip().lower()
            if v.startswith("0.0.0.0") or v.startswith("::") or v == "[::]":
                add("bind-all-interfaces", "medium",
                    "SIP binds to all interfaces (0.0.0.0)", ev(e),
                    "Binding everywhere exposes SIP on interfaces that may "
                    "face the Internet, relying only on the firewall.",
                    "Bind to the LAN/VPN address your phones use, and keep "
                    "5060/5061 closed to the Internet where possible.")
                break
    for key in ("bindport", "port"):
        for e in _entries(parsed, key):
            if _to_int(e["value"]) == 5060 and e["section"].lower() == "general":
                add("default-sip-port", "low", "Default SIP port 5060 is used",
                    ev(e),
                    "Port 5060 is scanned constantly; it is not a secret, "
                    "but a non-default port cuts background noise.",
                    "Consider a non-standard port plus firewall allow-listing; "
                    "never rely on the port alone for security.")
                break
    for key in ("useragent", "servername", "sdpsession", "sdpowner", "realm"):
        for e in _entries(parsed, key):
            if e["value"].strip().lower() in ("asterisk", "freepbx", ""):
                add("default-fingerprint", "low",
                    f"{key} reveals the PBX software", ev(e),
                    "Default banners help attackers pick known exploits.",
                    f"Set a neutral {key} value that does not name the PBX.")
                break
    for e in _entries(parsed, "srvlookup"):
        if _yes(e["value"]):
            add("srvlookup-yes", "low", "srvlookup=yes enables DNS SRV lookups",
                ev(e),
                "SRV lookups can send calls to hosts chosen by DNS answers.",
                "Set srvlookup=no unless you dial SIP URIs by domain.")
            break
    for e in _entries(parsed, "pedantic"):
        if _no(e["value"]):
            add("pedantic-no", "low", "pedantic=no relaxes SIP parsing",
                ev(e), "Relaxed parsing accepts malformed SIP that strict "
                "mode would reject.", "Set pedantic=yes.")
            break

    # ------------------------------------------------ register strings / trunks
    for e in _entries(parsed, "register"):
        v = e["value"].strip()
        m = re.match(r"([^:@\s]+):([^@\s]+)@([^/\s]+)", v)
        if m:
            user, secret, host = m.groups()
            probs = _secret_problems(secret.split(":")[0], user)
            if probs:
                add("register-weak-secret", "high",
                    "Trunk register string uses a weak secret", ev(e),
                    "A guessed trunk secret lets attackers register as your "
                    "trunk or place calls on your account.",
                    "Use a long random trunk secret from your provider and "
                    "store the config with 600 permissions.")
            if _is_private_or_local(host):
                pass
            elif re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
                add("register-to-ip", "low", "Trunk registers to a bare IP address",
                    ev(e),
                    "Registering to an IP skips hostname/TLS identity checks.",
                    "Register to the provider hostname over TLS where offered.")
        if "~" not in v and "/" not in v:
            add("register-no-expiry", "low",
                "Register string has no expiry/contact suffix", ev(e),
                "Without an explicit expiry the registration lifetime is "
                "whatever the provider chooses.",
                "Add an expiry, e.g. register => user:secret@host/extension~3600.")
        break
    for sec, m in peer_maps:
        host = (m.get("host", [""])[-1] or "").strip()
        if host and host.lower() not in ("dynamic",) and \
                not _is_private_or_local(host) and \
                re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) and \
                "trunk" in sec["name"].lower():
            add("trunk-host-ip", "low", "Trunk host is a bare public IP",
                f"[{sec['name']}] host={host}",
                "IP-only trunks skip hostname/TLS identity verification.",
                "Use the provider hostname with TLS and certificate checks.")
            break

    # ------------------------------------------------ voicemail
    vm_entries = [e for e in parsed["entries"] if e["key"].isdigit()
                  and "=>" in e["raw"]]
    weak_pins, pin_equals_ext, short_pins = [], [], []
    for e in vm_entries:
        pin = e["value"].split(",")[0].strip()
        if not pin.isdigit():
            continue
        if pin in WEAK_PINS:
            weak_pins.append(e)
        elif pin == e["key"]:
            pin_equals_ext.append(e)
        elif len(pin) < 6:
            short_pins.append(e)
    if weak_pins:
        add("voicemail-weak-pin", "high", "A voicemail PIN is a well-known weak PIN",
            ev(weak_pins[0], f"{len(weak_pins)} weak PIN(s)"),
            "Weak voicemail PINs are guessed to listen to messages and, on "
            "some systems, to dial out.",
            "Use 6+ digit random PINs, never 1234/0000 or the extension.")
    if pin_equals_ext:
        add("voicemail-pin-equals-extension", "high",
            "Voicemail PIN equals the extension number",
            ev(pin_equals_ext[0]),
            "Extension-as-PIN is the first voicemail guess.",
            "Set a random 6+ digit PIN different from the extension.")
    if short_pins:
        add("voicemail-pin-short", "medium", "A voicemail PIN is shorter than 6 digits",
            ev(short_pins[0]),
            "Short PINs have few combinations and fall to guessing.",
            "Use 6+ digit random voicemail PINs.")
    for key in ("attach", "delete"):
        for e in _entries(parsed, key):
            if key == "attach" and _yes(e["value"]) and \
                    e["section"].lower() in ("general", "default"):
                add("voicemail-attach-yes", "low",
                    "Voicemail audio is attached to email (attach=yes)", ev(e),
                    "Emailed voicemail copies sensitive messages outside the "
                    "PBX, often unencrypted.",
                    "Set attach=no, or send only to mailboxes you control "
                    "over TLS.")
                break
    for e in _entries(parsed, "maxmsg"):
        v = _to_int(e["value"])
        if v is not None and v > 200:
            add("voicemail-maxmsg-high", "low", f"maxmsg={v} allows huge mailboxes",
                ev(e), "Unbounded mailboxes fill disk and keep old messages "
                "forever.", "Set a modest maxmsg and maxsecs per mailbox.")
            break
    for e in _entries(parsed, "saycid"):
        if _yes(e["value"]):
            add("voicemail-saycid", "info", "Voicemail announces caller ID (saycid=yes)",
                ev(e), "Caller ID announcement is a privacy choice, not a "
                "flaw by itself.", "Keep saycid only if users need it.")
            break

    # ------------------------------------------------ manager / HTTP / RTP ranges
    for sec in parsed["sections"].get("general", []):
        m = _section_map(sec)
        if _yes(m.get("enabled", ["no"])[-1]) and \
                ("manager" in raw or m.get("webenabled")):
            bind = (m.get("bindaddr", [""])[-1] or "").strip()
            if bind.startswith("0.0.0.0"):
                add("manager-open-bind", "critical",
                    "Asterisk Manager Interface binds to all interfaces",
                    "[general] enabled=yes, bindaddr=0.0.0.0",
                    "AMI can originate calls and run commands; exposing it "
                    "widely is extremely dangerous.",
                    "Bind AMI to 127.0.0.1, use strong secrets and permit "
                    "only the hosts that need it.")
    for sec, m in peer_maps:
        if "read" in m or "write" in m:
            rw = {t.strip().lower() for t in
                  (m.get("read", [""])[-1] + "," +
                   m.get("write", [""])[-1]).split(",")}
            if rw & {"all", "system", "command"}:
                add("manager-all-permissions", "high",
                    "A manager user has all/system/command permissions",
                    f"[{sec['name']}] read/write includes all/system/command",
                    "AMI system/command access is effectively shell-level "
                    "control of the PBX.",
                    "Grant only the AMI classes each integration needs; "
                    "never system/command to network users.")
                break
    for e in _entries(parsed, "webenabled"):
        if _yes(e["value"]):
            add("manager-webenabled", "medium", "AMI over HTTP is enabled (webenabled=yes)",
                ev(e),
                "HTTP AMI widens the management attack surface.",
                "Set webenabled=no unless a tool you own requires it.")
            break
    http_enabled = [e for e in _entries(parsed, "enabled")
                    if _yes(e["value"])]
    if http_enabled and ("http.conf" in raw or "tlsenable" in raw) and \
            not any(_yes(v) for v in _values(parsed, "tlsenable")) and \
            "tlsenable" in raw:
        add("http-no-tls", "medium", "Built-in HTTP server runs without TLS",
            ev(http_enabled[0]),
            "Clear-text HTTP management/ARI traffic can be sniffed.",
            "Enable tlsenable with a certificate, or disable the HTTP "
            "server if unused.")
    rtp_start = _to_int(gval("rtpstart") or "")
    rtp_end = _to_int(gval("rtpend") or "")
    if rtp_start and rtp_end and rtp_end - rtp_start > 2000:
        add("rtp-range-wide", "low",
            f"RTP port range is very wide ({rtp_start}-{rtp_end})",
            f"rtpstart={rtp_start}, rtpend={rtp_end}",
            "A huge RTP range forces a huge firewall opening.",
            "Narrow rtp.conf to the ports you need (e.g. 10000-10200) and "
            "open only those in the firewall.")

    # ------------------------------------------------ dialplan exposure
    dialplan = [e for e in parsed["entries"]
                if e["key"] in ("exten", "same", "include", "switch")]
    dial_text = "\n".join(e["raw"] for e in dialplan)
    if dialplan:
        if re.search(r"(?i)\bDISA\s*\(", dial_text):
            add("dialplan-disa", "critical", "Dialplan uses DISA (dial-tone access)",
                "DISA(...) found in dialplan",
                "DISA gives callers a fresh dial tone; if reachable without "
                "strong authentication it is a direct toll-fraud path.",
                "Remove DISA, or guard it with Authenticate() using a long "
                "PIN, a restricted context and call limits.")
        open_dial = any(
            re.search(r"(?i)Dial\s*\(\s*(SIP|PJSIP|IAX2)\s*/\s*\$\{EXTEN",
                      e["raw"]) and
            ("." in e["value"].split(",")[0] or
             e["section"].lower() in TRUSTED_CONTEXTS)
            for e in dialplan if e["key"] in ("exten", "same"))
        if open_dial:
            add("dialplan-open-dial", "critical",
                "Dialplan dials the caller-supplied extension directly",
                "open pattern with Dial(SIP/${EXTEN}) found",
                "Dialling ${EXTEN} unchecked lets callers reach arbitrary "
                "destinations through your trunks.",
                "Match explicit patterns, check the destination class "
                "(local/national/international) and require authentication "
                "for outbound routes.")
        if re.search(r"(?i)exten\s*=>\s*_?\.?\s*,", dial_text) or \
                re.search(r"(?i)exten\s*=>\s*_\.\s*,", dial_text):
            add("dialplan-catchall-pattern", "high",
                "Dialplan has a catch-all _. pattern",
                "exten => _.,... found",
                "A catch-all pattern matches every number, including "
                "international and premium destinations.",
                "Replace _. with explicit patterns for the destinations "
                "you actually allow.")
        if re.search(r"(?i)exten\s*=>\s*_X\.\s*,", dial_text):
            add("dialplan-open-pattern", "high",
                "Dialplan has an open _X. pattern",
                "exten => _X.,... found",
                "_X. matches any number of any length, including costly "
                "international routes.",
                "Use bounded patterns (e.g. _0[1-9]XXXXXXXXX) per route "
                "class with PIN/limit checks for expensive routes.")
        if re.search(r"(?i)exten\s*=>\s*_(011|00)X", dial_text) and \
                "authenticate" not in dial_text.lower():
            add("dialplan-international-no-auth", "high",
                "International pattern has no Authenticate() check",
                "_011X./_00X. pattern without Authenticate()",
                "International dialling is the expensive route attackers "
                "want; it should need extra authorisation.",
                "Guard international patterns with Authenticate(), per-user "
                "permissions and call limits, or remove them if unused.")
        if re.search(r"(?i)\b(System|Shell|AGI|EAGI)\s*\(", dial_text):
            add("dialplan-system-app", "high",
                "Dialplan runs System()/AGI() commands",
                "System()/Shell()/AGI() found in dialplan",
                "Shell/AGI in the dialplan can turn a call into code "
                "execution if caller input reaches it.",
                "Remove System()/Shell() from call paths; keep AGI scripts "
                "reviewed, with no unsanitised caller input.")
        if re.search(r"(?i)\bTransfer\s*\(", dial_text):
            add("dialplan-transfer-app", "medium",
                "Dialplan uses the Transfer() application",
                "Transfer(...) found in dialplan",
                "Transfer() can redirect callers to destinations outside "
                "your dialplan controls.",
                "Remove Transfer() unless required, and restrict its targets.")
        for e in dialplan:
            if e["key"] == "include" and \
                    e["value"].strip().lower() in TRUSTED_CONTEXTS | {"from-internal"}:
                # Including from-internal into a public context is the risk;
                # including it inside internal contexts is normal FreePBX.
                if e["section"].lower() in TRUSTED_CONTEXTS | {"public",
                                                                "incoming"}:
                    add("dialplan-include-trusted", "critical",
                        "A public context includes an internal/trusted context",
                        ev(e),
                        "Including from-internal into a public context gives "
                        "outside callers internal dialling rights.",
                        "Never include internal contexts into public/incoming "
                        "contexts; keep inbound contexts minimal.")
                    break
        if "absolutetimeout" not in dial_text.lower() and \
                "timeout(absolute" not in dial_text.lower() and \
                re.search(r"(?i)\bDial\s*\(", dial_text):
            add("dialplan-no-absolute-timeout", "low",
                "Outbound Dial() has no absolute timeout",
                "Dial() found, no AbsoluteTimeout/TIMEOUT(absolute)",
                "Calls without a hard cap can run (and bill) for hours.",
                "Set TIMEOUT(absolute)=7200 (or your policy) before outbound "
                "Dial() and use Dial timeouts.")
    # includes of other config files: audit them too
    for inc in parsed["includes"]:
        if inc["value"].startswith("/tmp") or ".." in inc["value"]:
            add("include-unsafe-path", "medium",
                "Config includes a file from an unsafe path",
                f"line {inc['line']}: #include {inc['value']}",
                "Including files from /tmp or via .. lets whoever writes "
                "there change your PBX config.",
                "Include only files in /etc/asterisk owned by the PBX user.")
            break
    if parsed["includes"]:
        add("include-files-present", "info",
            f"{len(parsed['includes'])} #include file(s) referenced",
            "; ".join(i["value"] for i in parsed["includes"][:3]),
            "Included files can override these settings; this audit only "
            "sees the text you pasted.",
            "Paste included files too, or audit them separately.")

    # ------------------------------------------------ brute-force protection
    if "fail2ban" not in raw:
        add("fail2ban-not-mentioned", "low",
            "No fail2ban / rate-limiting mention in the pasted config",
            "fail2ban not mentioned",
            "SIP secrets are guessed online around the clock; without "
            "fail2ban or firewall rate limiting, guessing never slows down.",
            "Run fail2ban with the asterisk jail (and/or FreePBX responsive "
            "firewall), and note it in your config comments.")
    if "firewall" not in raw and "iptables" not in raw and \
            "nftables" not in raw and "responsive" not in raw:
        add("firewall-not-mentioned", "info",
            "No firewall mention in the pasted config",
            "firewall not mentioned",
            "Config hardening works best with a firewall that only allows "
            "SIP/RTP from known addresses where possible.",
            "Allow 5060/5061 and your RTP range only from phone/provider "
            "addresses; note the rules with the config.")

    # ------------------------------------------------ summary + score
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    contexts = sorted({(m.get("context", [""])[-1] or "").strip()
                       for _, m in peer_maps
                       if (m.get("context", [""])[-1] or "").strip()})
    config = {
        "section_count": sum(len(v) for v in parsed["sections"].values()),
        "peer_count": len(peers),
        "entry_count": len(parsed["entries"]),
        "allowguest": allowguest if allowguest is not None else "not set",
        "alwaysauthreject": aar if aar is not None else "not set",
        "transports": sorted(set(transports + protocols)) or ["not set"],
        "tls_enabled": bool(tls_on),
        "media_encryption": sorted({e["value"].strip().lower()
                                    for _, e in enc_values}) or ["not set"],
        "contexts": contexts,
        "codecs_allowed": sorted(set(codecs)),
        "voicemail_boxes": len(vm_entries),
        "dialplan_lines": len(dialplan),
        "register_lines": len(_entries(parsed, "register")),
        "fail2ban_mentioned": "fail2ban" in raw,
        "secrets_checked": len(secret_entries),
    }
    return {"name": name, "score": score, "grade": grade_for(score),
            "findings": findings, "counts": counts, "config": config}
