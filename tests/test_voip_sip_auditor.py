import io
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from checker import (SEVERITY_POINTS, audit_text, grade_for, parse_config,
                     redact)
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown
import db as dbmod

ROOT = os.path.join(os.path.dirname(__file__), "..")
STRONG = "Qw7zX2pL9mK4vN8sT3rY6bH"


def audit(body):
    return audit_text(body, "test")


def ids(result):
    return {f["id"] for f in result["findings"]}


def sev(result, fid):
    return next(f["severity"] for f in result["findings"] if f["id"] == fid)


def peer(extra="", secret=STRONG, context="from-internal"):
    return (f"[general]\nallowguest=no\nalwaysauthreject=yes\n"
            f"[1001]\ntype=peer\nhost=dynamic\nsecret={secret}\n"
            f"context={context}\ncall-limit=2\n"
            f"deny=0.0.0.0/0.0.0.0\npermit=192.168.1.0/255.255.255.0\n"
            f"{extra}")


# --------------------------------------------------------------------- demos
def test_demo_good_scores_100():
    r = run_demo("good")
    assert r["score"] == 100 and r["grade"] == "A" and r["findings"] == []


def test_demo_mixed_is_in_the_middle():
    r = run_demo("mixed")
    assert r["score"] == 63 and r["grade"] == "C" and r["findings"]


def test_demo_bad_scores_zero():
    r = run_demo("bad")
    assert r["score"] == 0 and r["grade"] == "F"
    assert len(r["findings"]) >= 30
    assert r["counts"]["critical"] >= 3
    scores = [run_demo(k)["score"] for k in ("good", "mixed", "bad")]
    assert scores == sorted(scores, reverse=True)


def test_demo_unknown_returns_none():
    assert run_demo("nope") is None
    assert set(DEMO_CONFIGS) == {"good", "mixed", "bad"}


@pytest.mark.parametrize("score,grade", [
    (100, "A"), (90, "A"), (89, "B"), (75, "B"), (74, "C"), (60, "C"),
    (59, "D"), (40, "D"), (39, "F"), (0, "F")])
def test_grade_boundaries(score, grade):
    assert grade_for(score) == grade


def test_severity_points():
    assert SEVERITY_POINTS == {"critical": 25, "high": 15, "medium": 8,
                               "low": 3, "info": 0}


def test_score_matches_deductions():
    r = run_demo("mixed")
    assert r["score"] == 100 - sum(SEVERITY_POINTS[f["severity"]]
                                   for f in r["findings"])


def test_finding_shape():
    for f in run_demo("bad")["findings"]:
        assert set(f) == {"id", "severity", "title", "evidence", "why", "fix"}
        assert f["severity"] in SEVERITY_POINTS
        assert f["title"] and f["why"] and f["fix"]


def test_findings_sorted_by_severity():
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [order[f["severity"]] for f in run_demo("bad")["findings"]]
    assert ranks == sorted(ranks)


@pytest.mark.parametrize("bad", ["", "   ", "\n\n", "; only a comment\n"])
def test_empty_config_rejected(bad):
    with pytest.raises(ValueError):
        audit_text(bad)


def test_no_config_rejected():
    with pytest.raises(ValueError):
        audit_text("# just a comment\n")


# -------------------------------------------------------------------- parser
def test_parser_sections_and_entries():
    p = parse_config("[general]\nallowguest=no\n\n[1001]\nsecret=abc\n")
    assert set(p["sections"]) == {"general", "1001"}
    assert p["entries"][0]["key"] == "allowguest"
    assert p["entries"][0]["line"] == 2


def test_parser_skips_comments():
    p = parse_config("; comment\n# comment\n[general]\nallowguest=no ; inline\n")
    assert len(p["entries"]) == 1
    assert p["entries"][0]["value"] == "no"


def test_parser_template_section():
    p = parse_config("[phone](!)\ntype=peer\n[1001](phone)\nsecret=x\n")
    assert p["sections"]["phone"][0]["is_template"] is True
    assert p["sections"]["1001"][0]["inherits"] == "phone"


def test_parser_include_recorded():
    p = parse_config("#include sip_custom.conf\n[general]\nallowguest=no\n")
    assert p["includes"][0]["value"] == "sip_custom.conf"


def test_parser_dialplan_arrow():
    p = parse_config("[from-internal]\nexten => _1XXX,1,Dial(PJSIP/${EXTEN})\n")
    assert p["entries"][0]["key"] == "exten"
    assert "_1XXX" in p["entries"][0]["value"]


def test_evidence_has_line_number():
    r = audit("[general]\nallowguest=yes\n")
    f = next(f for f in r["findings"] if f["id"] == "allowguest-yes")
    assert f["evidence"].startswith("line 2:")


# ------------------------------------------------------------------- redaction
@pytest.mark.parametrize("raw,secret", [
    ("secret=SuperSecret123", "SuperSecret123"),
    ("password=SuperSecret123", "SuperSecret123"),
    ("md5secret=abcdef0123456789", "abcdef0123456789"),
    ("register => user:SuperSecret123@sip.example.com", "SuperSecret123"),
    ("1001 => 864209,Reception", "864209"),
])
def test_redact_hides_secrets(raw, secret):
    assert secret not in redact(raw)
    assert "[REDACTED]" in redact(raw)


def test_findings_never_leak_secret():
    r = audit(peer(secret="password"))
    assert "password" not in " ".join(
        f["evidence"] for f in r["findings"] if f["id"] == "secret-weak")
    r2 = run_demo("bad")
    blob = str(r2["findings"]) + str(r2["config"])
    assert "secret=password" not in blob
    assert "1234,Reception" not in blob


# --------------------------------------------------------------- guest / auth
def test_allowguest_yes_critical():
    r = audit("[general]\nallowguest=yes\n")
    assert sev(r, "allowguest-yes") == "critical"


def test_allowguest_missing():
    r = audit("[general]\ntransport=tls\n")
    assert "allowguest-missing" in ids(r)


def test_allowguest_no_ok():
    assert "allowguest-yes" not in ids(audit(peer()))
    assert "allowguest-missing" not in ids(audit(peer()))


def test_anonymous_section_critical():
    r = audit(peer() + "\n[anonymous]\ntype=friend\ncontext=default\n")
    assert sev(r, "anonymous-section") == "critical"


def test_allow_unauthenticated():
    r = audit(peer() + "\n[1002]\ntype=endpoint\nallow_unauthenticated=yes\n")
    assert "allow-unauthenticated" in ids(r)


@pytest.mark.parametrize("body,fid", [
    ("[general]\nalwaysauthreject=no\n", "alwaysauthreject-no"),
    ("[general]\nallowguest=no\n", "alwaysauthreject-missing"),
    ("[general]\nauth_options_requests=no\n", "auth-options-off"),
    ("[general]\nauth_message_requests=no\n", "auth-message-off"),
])
def test_auth_behaviour(body, fid):
    assert fid in ids(audit(body))


def test_alwaysauthreject_yes_ok():
    assert "alwaysauthreject-no" not in ids(audit(peer()))
    assert "alwaysauthreject-missing" not in ids(audit(peer()))


# ------------------------------------------------------------- transport / TLS
@pytest.mark.parametrize("body,fid", [
    ("[general]\ntransport=udp\n", "transport-udp-only"),
    ("[general]\ntransport=udp,tls\ntlsenable=yes\n"
     "tlscertfile=/etc/asterisk/pbx.crt\n", "transport-udp-also"),
    ("[general]\nallowguest=no\n", "tls-missing"),
    ("[general]\ntlsenable=yes\ntlsmethod=sslv3\n"
     "tlscertfile=/etc/asterisk/pbx.crt\n", "tls-old-version"),
    ("[general]\ntlsenable=yes\ntlsmethod=tlsv1\n"
     "tlscertfile=/etc/asterisk/pbx.crt\n", "tls-old-version"),
    ("[general]\ntlsenable=yes\n", "tls-cert-missing"),
    ("[general]\ntlsenable=yes\ntlscertfile=/x.crt\ntlsverifyclient=no\n",
     "tls-verify-off"),
    ("[general]\ntlsenable=yes\ntlscertfile=/x.crt\ntlsclientmethod=sslv2\n",
     "tls-client-old"),
    ("[t]\ntype=transport\nprotocol=udp\nbind=192.168.1.10:5060\n",
     "transport-udp-only"),
])
def test_transport_tls(body, fid):
    assert fid in ids(audit(body))


def test_tls_good_ok():
    r = audit("[general]\ntransport=tls\ntlsenable=yes\n"
              "tlscertfile=/etc/asterisk/pbx.crt\ntlsmethod=tlsv1_2\n"
              "tlsverifyclient=yes\n")
    assert not ({"transport-udp-only", "tls-missing", "tls-old-version",
                 "tls-cert-missing", "tls-verify-off"} & ids(r))


# ---------------------------------------------------------------------- SRTP
@pytest.mark.parametrize("body,fid", [
    ("[general]\nencryption=no\n", "srtp-off"),
    (peer(extra="media_encryption=no\n"), "srtp-off"),
    ("[general]\nallowguest=no\n", "srtp-missing"),
    (peer(extra="media_encryption=sdes\nmedia_encryption_optimistic=yes\n"),
     "media-encryption-optimistic-yes"),
    (peer(extra="media_encryption=sdes\nsrtp_tag_32=yes\n"), "srtp-tag-32-yes"),
    (peer(extra="media_encryption=dtls\ndtls_verify=no\n"), "dtls-verify-no"),
    (peer(extra="webrtc=yes\n"), "webrtc-without-dtls"),
])
def test_srtp(body, fid):
    assert fid in ids(audit(body))


def test_srtp_sdes_ok():
    r = audit(peer(extra="media_encryption=sdes\n"))
    assert "srtp-off" not in ids(r) and "srtp-missing" not in ids(r)


# -------------------------------------------------------------------- secrets
@pytest.mark.parametrize("secret,fid", [
    ("password", "secret-weak"),
    ("asterisk", "secret-weak"),
    ("1001", "secret-equals-extension"),
    ("8642095317", "secret-digits-only"),
    ("Ab3!x", "secret-short"),
    ("Ab3!xY9zQ2", "secret-short"),
    ("Ab3!xY9zQ2wE7r", "secret-short"),
    ("", "secret-empty"),
])
def test_secret_problems(secret, fid):
    assert fid in ids(audit(peer(secret=secret)))


def test_secret_short_severity_scales():
    assert sev(audit(peer(secret="Ab3!x")), "secret-short") == "critical"
    assert sev(audit(peer(secret="Ab3!xY9zQ2wE7r")), "secret-short") == "medium"


def test_strong_secret_ok():
    r = audit(peer())
    assert not ({"secret-weak", "secret-short", "secret-digits-only",
                 "secret-equals-extension", "secret-empty"} & ids(r))


def test_peer_no_secret_critical():
    body = ("[general]\nallowguest=no\n[1001]\ntype=peer\nhost=dynamic\n"
            "context=from-internal\n")
    assert sev(audit(body), "peer-no-secret") == "critical"


def test_endpoint_no_auth_critical():
    body = ("[general]\nallowguest=no\n[1001]\ntype=endpoint\n"
            "context=from-internal\n")
    assert "peer-no-secret" in ids(audit(body))


def test_endpoint_with_auth_ok():
    body = peer() + ("\n[1002]\ntype=endpoint\ncontext=from-internal\n"
                     "auth=1002-auth\nacl=lan\n"
                     "[1002-auth]\ntype=auth\nusername=phone2\n"
                     f"password={STRONG}\n")
    assert "peer-no-secret" not in ids(audit(body))


def test_static_trunk_ip_auth_ok():
    body = ("[general]\nallowguest=no\n[provider-trunk]\ntype=peer\n"
            "host=198.51.100.20\ncontext=from-trunk\n"
            "deny=0.0.0.0/0.0.0.0\npermit=198.51.100.20/255.255.255.255\n")
    assert "peer-no-secret" not in ids(audit(body))


def test_duplicate_secret():
    body = peer() + (f"\n[1002]\ntype=peer\nhost=dynamic\nsecret={STRONG}\n"
                     "context=from-internal\n")
    assert "secret-duplicated" in ids(audit(body))


def test_md5secret_short():
    assert "md5secret-short" in ids(audit(peer(extra="md5secret=abc123\n")))


def test_register_weak_secret():
    body = peer() + "\n[general]\nregister => trunk:1234@sip.example.com/1001~3600\n"
    assert "register-weak-secret" in ids(audit(body))


def test_register_strong_ok():
    body = ("[general]\nallowguest=no\n"
            f"register => trunk:{STRONG}@sip.example.com/1001~3600\n")
    r = audit(body)
    assert "register-weak-secret" not in ids(r)
    assert "register-no-expiry" not in ids(r)


def test_register_to_ip_and_no_expiry():
    body = f"[general]\nregister => trunk:{STRONG}@198.51.100.20\n"
    r = audit(body)
    assert "register-to-ip" in ids(r)
    assert "register-no-expiry" in ids(r)


# ------------------------------------------------------------------------ ACL
@pytest.mark.parametrize("extra,fid", [
    ("permit=0.0.0.0/0.0.0.0\n", "acl-open"),
    ("permit=0.0.0.0/0\n", "acl-open"),
    ("permit=11.0.0.0/8\n", "acl-broad"),
])
def test_acl_open_broad(extra, fid):
    body = ("[general]\nallowguest=no\n[1001]\ntype=peer\nhost=dynamic\n"
            f"secret={STRONG}\ncontext=from-internal\ndeny=0.0.0.0/0.0.0.0\n"
            + extra)
    assert fid in ids(audit(body))


def test_permit_without_deny():
    body = ("[general]\nallowguest=no\n[1001]\ntype=peer\nhost=dynamic\n"
            f"secret={STRONG}\ncontext=from-internal\n"
            "permit=192.168.1.0/255.255.255.0\n")
    assert "permit-without-deny" in ids(audit(body))


def test_peer_no_acl():
    body = ("[general]\nallowguest=no\n[1001]\ntype=peer\nhost=dynamic\n"
            f"secret={STRONG}\ncontext=from-internal\ncall-limit=2\n")
    assert "peer-no-acl" in ids(audit(body))


def test_peer_with_acl_ok():
    assert "peer-no-acl" not in ids(audit(peer()))
    assert "acl-open" not in ids(audit(peer()))


def test_identify_match_open():
    body = peer() + "\n[id1]\ntype=identify\nendpoint=1001\nmatch=0.0.0.0/0\n"
    assert sev(audit(body), "acl-open") == "critical"


# -------------------------------------------------------------------- contexts
@pytest.mark.parametrize("ctx", ["default", "from-trunk", "from-pstn"])
def test_peer_trusted_context(ctx):
    assert sev(audit(peer(context=ctx)), "peer-trusted-context") == "critical"


def test_trunk_from_trunk_ok():
    body = ("[general]\nallowguest=no\n[provider-trunk]\ntype=peer\n"
            f"host=sip.example.com\nsecret={STRONG}\ncontext=from-trunk\n"
            "deny=0.0.0.0/0.0.0.0\npermit=198.51.100.20/255.255.255.255\n")
    assert "peer-trusted-context" not in ids(audit(body))


def test_general_trusted_context():
    assert "general-context-trusted" in ids(
        audit("[general]\ncontext=default\nallowguest=no\n"))


def test_peer_no_context():
    body = ("[general]\nallowguest=no\n[1001]\ntype=peer\nhost=dynamic\n"
            f"secret={STRONG}\ndeny=0.0.0.0/0.0.0.0\n"
            "permit=192.168.1.0/255.255.255.0\n")
    assert "peer-no-context" in ids(audit(body))


# ------------------------------------------------------------ insecure / flags
@pytest.mark.parametrize("value,fid", [
    ("very", "insecure-very"), ("invite,port", "insecure-very"),
    ("invite", "insecure-invite-port"), ("port", "insecure-invite-port"),
])
def test_insecure(value, fid):
    assert fid in ids(audit(peer(extra=f"insecure={value}\n")))


def test_insecure_no_ok():
    r = audit(peer(extra="insecure=no\n"))
    assert "insecure-very" not in ids(r)
    assert "insecure-invite-port" not in ids(r)


@pytest.mark.parametrize("key,fid", [
    ("promiscredir", "promiscredir-yes"),
    ("allowoverlap", "allowoverlap-yes"),
    ("videosupport", "videosupport-yes"),
    ("trustrpid", "trustrpid-yes"),
    ("directmedia", "directmedia-yes"),
    ("canreinvite", "directmedia-yes"),
])
def test_risky_flags(key, fid):
    assert fid in ids(audit(peer(extra=f"{key}=yes\n")))


def test_type_friend():
    body = peer().replace("type=peer", "type=friend")
    assert "type-friend" in ids(audit(body))


# ------------------------------------------------------------------------- NAT
@pytest.mark.parametrize("body,fid", [
    ("[general]\nnat=yes\nexternip=203.0.113.10\n"
     "localnet=192.168.1.0/255.255.255.0\n", "nat-yes-legacy"),
    ("[general]\nnat=force_rport,comedia\nlocalnet=192.168.1.0/255.255.255.0\n",
     "nat-no-externip"),
    ("[general]\nnat=force_rport,comedia\nexternip=203.0.113.10\n",
     "nat-no-localnet"),
    ("[general]\nforce_rport=yes\n", "nat-rewrite-general"),
])
def test_nat(body, fid):
    assert fid in ids(audit(body))


def test_nat_good_ok():
    r = audit("[general]\nnat=force_rport,comedia\nexternip=203.0.113.10\n"
              "localnet=192.168.1.0/255.255.255.0\n")
    assert not ({"nat-yes-legacy", "nat-no-externip", "nat-no-localnet"}
                & ids(r))


# ------------------------------------------------------- expiry / qualify etc.
@pytest.mark.parametrize("body,fid", [
    ("[general]\ndefaultexpiry=86400\n", "defaultexpiry-high"),
    ("[general]\nmaxexpiry=86400\n", "maxexpiry-high"),
    ("[a]\ntype=aor\nmaximum_expiration=86400\n", "maximum-expiration-high"),
    ("[a]\ntype=aor\ndefault_expiration=86400\n", "default-expiration-high"),
    ("[general]\nminexpiry=10\n", "minexpiry-low"),
    ("[general]\nqualify=no\n", "qualify-no"),
    ("[a]\ntype=aor\nqualify_frequency=0\n", "qualify-frequency-zero"),
    ("[a]\ntype=aor\nmax_contacts=20\n", "max-contacts-high"),
    ("[a]\ntype=aor\nremove_existing=no\n", "remove-existing-no"),
])
def test_expiry_qualify(body, fid):
    assert fid in ids(audit(body))


def test_expiry_good_ok():
    r = audit("[general]\ndefaultexpiry=1800\nmaxexpiry=3600\nminexpiry=300\n"
              "qualify=yes\n")
    assert not ({"defaultexpiry-high", "maxexpiry-high", "minexpiry-low",
                 "qualify-no"} & ids(r))


# ----------------------------------------------------------------- DTMF/codecs
@pytest.mark.parametrize("body,fid", [
    (peer(extra="dtmfmode=inband\n"), "dtmf-inband"),
    (peer(extra="dtmfmode=auto\n"), "dtmf-auto"),
    ("[general]\ndisallow=all\nallow=all\n", "codecs-allow-all"),
    ("[general]\nallow=ulaw,alaw\n", "codecs-no-disallow-all"),
    (peer(), "codecs-not-restricted"),
    ("[general]\ndisallow=all\nallow=ulaw,h264,gsm\n", "codecs-risky"),
])
def test_dtmf_codecs(body, fid):
    assert fid in ids(audit(body))


def test_codecs_good_ok():
    r = audit("[general]\ndisallow=all\nallow=ulaw,alaw,g722,opus\n"
              "dtmfmode=rfc2833\n")
    assert not ({"codecs-allow-all", "codecs-no-disallow-all", "codecs-risky",
                 "dtmf-inband", "dtmf-auto"} & ids(r))


# ------------------------------------------------------------ transfers/limits
@pytest.mark.parametrize("body,fid", [
    ("[general]\nallowtransfer=yes\n", "allowtransfer-yes"),
    (peer(extra="allow_transfer=yes\n"), "allowtransfer-yes"),
    ("[general]\nblindxfer=#1\n", "feature-transfer-enabled"),
    ("[general]\natxfer=*2\n", "feature-transfer-enabled"),
    ("[general]\nallowguest=no\n[1001]\ntype=peer\nhost=dynamic\n"
     f"secret={STRONG}\ncontext=from-internal\n", "no-call-limit"),
    (peer(extra="call-limit=0\n"), "call-limit-zero"),
    ("[general]\nrtptimeout=0\n", "rtptimeout-zero"),
    (peer(), "rtptimeout-missing"),
    (peer(extra="max_audio_streams=10\n"), "max-streams-high"),
])
def test_transfers_limits(body, fid):
    assert fid in ids(audit(body))


def test_call_limit_ok():
    assert "no-call-limit" not in ids(audit(peer()))


# -------------------------------------------------------- bind / fingerprinting
@pytest.mark.parametrize("body,fid", [
    ("[general]\nbindaddr=0.0.0.0\n", "bind-all-interfaces"),
    ("[t]\ntype=transport\nprotocol=tls\nbind=0.0.0.0:5061\n"
     "cert_file=/x.crt\n", "bind-all-interfaces"),
    ("[general]\nbindport=5060\n", "default-sip-port"),
    ("[general]\nuseragent=Asterisk\n", "default-fingerprint"),
    ("[general]\nrealm=asterisk\n", "default-fingerprint"),
    ("[general]\nsrvlookup=yes\n", "srvlookup-yes"),
    ("[general]\npedantic=no\n", "pedantic-no"),
])
def test_bind_fingerprint(body, fid):
    assert fid in ids(audit(body))


# -------------------------------------------------------------------- voicemail
@pytest.mark.parametrize("body,fid", [
    ("[default]\n1001 => 1234,Reception,r@example.com\n",
     "voicemail-weak-pin"),
    ("[default]\n1001 => 0000,Reception,r@example.com\n",
     "voicemail-weak-pin"),
    ("[default]\n1001 => 1001,Reception,r@example.com\n",
     "voicemail-pin-equals-extension"),
    ("[default]\n1001 => 8642,Reception,r@example.com\n",
     "voicemail-pin-short"),
    ("[general]\nattach=yes\n", "voicemail-attach-yes"),
    ("[general]\nmaxmsg=999\n", "voicemail-maxmsg-high"),
    ("[general]\nsaycid=yes\n", "voicemail-saycid"),
])
def test_voicemail(body, fid):
    assert fid in ids(audit(body))


def test_voicemail_good_ok():
    r = audit("[general]\nattach=no\nmaxmsg=50\n"
              "[default]\n1001 => 864209,Reception,r@example.com\n")
    assert not ({"voicemail-weak-pin", "voicemail-pin-short",
                 "voicemail-pin-equals-extension", "voicemail-attach-yes"}
                & ids(r))
    assert r["config"]["voicemail_boxes"] == 1


# ------------------------------------------------------------ manager/http/rtp
@pytest.mark.parametrize("body,fid", [
    ("[general]\nenabled=yes\nwebenabled=no\nbindaddr=0.0.0.0\n",
     "manager-open-bind"),
    ("[admin]\nsecret=" + STRONG + "\nread=all,system\nwrite=command\n",
     "manager-all-permissions"),
    ("[general]\nwebenabled=yes\n", "manager-webenabled"),
    ("[general]\nenabled=yes\ntlsenable=no\n", "http-no-tls"),
    ("[general]\nrtpstart=10000\nrtpend=60000\n", "rtp-range-wide"),
])
def test_manager_http_rtp(body, fid):
    assert fid in ids(audit(body))


def test_manager_call_permission_not_all():
    # "call" contains "all" as a substring; it must not be flagged.
    body = ("[monitoring]\nsecret=" + STRONG + "\nread=call,reporting\n"
            "write=call\n")
    assert "manager-all-permissions" not in ids(audit(body))


def test_rtp_range_narrow_ok():
    r = audit("[general]\nrtpstart=10000\nrtpend=10200\n")
    assert "rtp-range-wide" not in ids(r)


# --------------------------------------------------------------------- dialplan
@pytest.mark.parametrize("body,fid", [
    ("[from-internal]\nexten => 9000,1,DISA(no-password,from-internal)\n",
     "dialplan-disa"),
    ("[from-internal]\nexten => _X.,1,Dial(SIP/${EXTEN})\n",
     "dialplan-open-dial"),
    ("[from-internal]\nexten => _.,1,Hangup()\n",
     "dialplan-catchall-pattern"),
    ("[from-internal]\nexten => _X.,1,Hangup()\n",
     "dialplan-open-pattern"),
    ("[from-internal]\nexten => _011X.,1,Dial(SIP/trunk/${EXTEN})\n",
     "dialplan-international-no-auth"),
    ("[from-internal]\nexten => 9001,1,System(echo hi)\n",
     "dialplan-system-app"),
    ("[from-internal]\nexten => 9001,1,AGI(script.agi)\n",
     "dialplan-system-app"),
    ("[from-internal]\nexten => 9002,1,Transfer(SIP/1001)\n",
     "dialplan-transfer-app"),
    ("[default]\ninclude => from-internal\n",
     "dialplan-include-trusted"),
    ("[from-internal]\nexten => _1XXX,1,Dial(PJSIP/${EXTEN},30)\n",
     "dialplan-no-absolute-timeout"),
])
def test_dialplan(body, fid):
    assert fid in ids(audit(body))


def test_dialplan_bounded_internal_ok():
    body = ("[from-internal]\nexten => _1XXX,1,Set(TIMEOUT(absolute)=7200)\n"
            " same => n,Dial(PJSIP/${EXTEN},30)\n")
    r = audit(body)
    assert "dialplan-open-dial" not in ids(r)
    assert "dialplan-no-absolute-timeout" not in ids(r)


def test_dialplan_international_with_auth_ok():
    body = ("[from-internal]\nexten => _011X.,1,Authenticate(864209)\n"
            " same => n,Set(TIMEOUT(absolute)=3600)\n"
            " same => n,Dial(PJSIP/trunk/${EXTEN},60)\n")
    assert "dialplan-international-no-auth" not in ids(audit(body))


def test_include_unsafe_and_info():
    r = audit("#include /tmp/evil.conf\n[general]\nallowguest=no\n")
    assert "include-unsafe-path" in ids(r)
    assert "include-files-present" in ids(r)
    r2 = audit("#include sip_custom.conf\n[general]\nallowguest=no\n")
    assert "include-unsafe-path" not in ids(r2)
    assert sev(r2, "include-files-present") == "info"


# ------------------------------------------------------- fail2ban / firewall
def test_fail2ban_missing_and_present():
    assert "fail2ban-not-mentioned" in ids(audit(peer()))
    assert "fail2ban-not-mentioned" not in ids(
        audit("; fail2ban asterisk jail\n" + peer()))


def test_firewall_info():
    assert sev(audit(peer()), "firewall-not-mentioned") == "info"
    assert "firewall-not-mentioned" not in ids(
        audit("; firewall rules\n" + peer()))


# ------------------------------------------------------------------ summary/db
def test_config_summary_shape():
    cfg = run_demo("good")["config"]
    for key in ("section_count", "peer_count", "allowguest",
                "alwaysauthreject", "transports", "tls_enabled",
                "media_encryption", "contexts", "codecs_allowed",
                "voicemail_boxes", "dialplan_lines", "fail2ban_mentioned"):
        assert key in cfg
    assert cfg["tls_enabled"] is True
    assert cfg["fail2ban_mentioned"] is True
    assert STRONG not in str(cfg)


def test_markdown_report():
    md = to_markdown(run_demo("mixed"))
    assert "# VoIP / SIP Security Audit" in md
    assert "63/100" in md and "Grade:** C" in md
    assert "BY: KADIM Mohamed" in md
    assert "transport-udp-only" in md


def test_markdown_good_no_findings():
    assert "No findings" in to_markdown(run_demo("good"))


def test_db_roundtrip(tmp_path):
    path = str(tmp_path / "test.db")
    with dbmod.init_db(path) as c:
        aid = dbmod.save_audit(c, run_demo("mixed"))
        rows = dbmod.list_audits(c)
        got = dbmod.get_audit(c, aid)
    assert rows[0]["id"] == aid and rows[0]["score"] == 63
    assert got["grade"] == "C" and got["findings"]
    assert got["counts"]["high"] == 1
    assert dbmod.get_audit(dbmod.init_db(path), 9999) is None


# ------------------------------------------------------------------------ CLI
def test_cli_demo_and_list(capsys):
    import cli
    assert cli.main(["--list-demos"]) == 0
    out = capsys.readouterr().out
    assert "good" in out and "mixed" in out and "bad" in out
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    assert "100/100 grade A" in capsys.readouterr().out


def test_cli_file_and_out(tmp_path, capsys):
    import cli
    src = tmp_path / "sip.conf"
    src.write_text(DEMO_CONFIGS["mixed"], encoding="utf-8")
    out_md = tmp_path / "report.md"
    assert cli.main(["--file", str(src), "--name", "office",
                     "--out", str(out_md), "--no-save"]) == 0
    assert "63/100" in capsys.readouterr().out
    assert "VoIP / SIP Security Audit" in out_md.read_text(encoding="utf-8")


def test_cli_no_args_returns_2(capsys):
    import cli
    assert cli.main([]) == 2


# ------------------------------------------------------------------------ web
@pytest.fixture()
def client(tmp_path):
    import app as appmod
    flask_app = appmod.create_app(str(tmp_path / "web.db"))
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


def test_web_index(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"VoIP SIP Security Auditor" in r.data
    assert b"KADIM Mohamed" in r.data


def test_web_demo_flow(client):
    r = client.post("/audit", data={"demo": "good"})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert page.status_code == 200
    assert b"100/100" in page.data
    md = client.get(r.headers["Location"] + ".md")
    assert md.status_code == 200
    assert b"VoIP / SIP Security Audit" in md.data


def test_web_paste_and_upload(client):
    r = client.post("/audit", data={"name": "office",
                                    "input": DEMO_CONFIGS["bad"]})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert b"0/100" in page.data
    r2 = client.post("/audit", data={
        "name": "upload", "input": "",
        "file": (io.BytesIO(DEMO_CONFIGS["mixed"].encode()), "sip.conf")},
        content_type="multipart/form-data")
    assert r2.status_code == 302
    assert b"63/100" in client.get(r2.headers["Location"]).data


def test_web_bad_demo_404_and_empty_400(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404
    assert client.post("/audit", data={"input": ""}).status_code == 400
    assert client.get("/audit/9999").status_code == 404
    assert client.get("/audit/9999.md").status_code == 404


def test_web_history_listed(client):
    client.post("/audit", data={"demo": "mixed"})
    assert b"Demo: mixed PBX" in client.get("/").data


# -------------------------------------------------------------------- project
def test_project_files_exist():
    for rel in ("checker.py", "demo_data.py", "app.py", "cli.py", "db.py",
                "report.py", "README.md", "LICENSE", "requirements.txt",
                "requirements-dev.txt", "templates/index.html",
                "templates/report.html", "static/style.css",
                "static/signature.svg"):
        assert os.path.isfile(os.path.join(ROOT, rel)), rel


def test_license_and_signature():
    with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as fh:
        assert "Copyright (c) 2026 KADIM Mohamed" in fh.read()
    with open(os.path.join(ROOT, "static/signature.svg"),
              encoding="utf-8") as fh:
        assert "<svg" in fh.read()


def test_port_3131():
    with open(os.path.join(ROOT, "app.py"), encoding="utf-8") as fh:
        assert "port=3131" in fh.read()
