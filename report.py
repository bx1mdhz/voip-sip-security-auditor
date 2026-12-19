"""Markdown report export."""


def to_markdown(audit):
    lines = [f"# VoIP / SIP Security Audit — {audit.get('name', '')}", "",
             f"**Score:** {audit.get('score')}/100  **Grade:** {audit.get('grade')}",
             "",
             "> Offline analysis of SIP/PBX config text only — no PBX or SIP "
             "server was contacted. Only audit config you own or have "
             "written permission to test. Secret values are redacted.", "",
             "## Config summary", ""]
    cfg = audit.get("config") or {}
    for k in ("section_count", "peer_count", "entry_count", "allowguest",
              "alwaysauthreject", "transports", "tls_enabled",
              "media_encryption", "contexts", "codecs_allowed",
              "voicemail_boxes", "dialplan_lines", "register_lines",
              "fail2ban_mentioned", "secrets_checked"):
        if k in cfg:
            lines.append(f"- **{k}:** `{cfg[k]}`")
    lines += ["", "## Findings", ""]
    if not audit.get("findings"):
        lines.append("No findings. This SIP config looks good.")
    for f in audit.get("findings", []):
        lines += [f"### [{f['severity'].upper()}] {f['title']}", "",
                  f"**ID:** `{f.get('id', '')}`", "",
                  f.get("why", ""), "",
                  f"**Evidence:** `{f.get('evidence', '')}`", "",
                  f"**Fix:** {f['fix']}", ""]
    lines += ["---", "", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)
