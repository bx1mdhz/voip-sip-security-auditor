"""Demo SIP/PBX configs: good / mixed / bad. Fictional examples only.

Secrets/PINs below are fake demo values, never used anywhere real.
Never put real secrets in a config you share.
"""
from checker import audit_text

GOOD = """
; Hardened example. fail2ban asterisk jail enabled; firewall allows
; 5061/tcp and RTP 10000-10200 only from LAN and provider addresses.
; ---- sip.conf / pjsip.conf (general) ----
[general]
context=public-restricted
allowguest=no
alwaysauthreject=yes
auth_options_requests=yes
auth_message_requests=yes
transport=tls
tlsenable=yes
tlsbindaddr=192.168.1.10:5061
tlscertfile=/etc/asterisk/keys/pbx.crt
tlsprivatekey=/etc/asterisk/keys/pbx.key
tlscafile=/etc/asterisk/keys/ca.crt
tlsmethod=tlsv1_2
tlsclientmethod=tlsv1_2
tlsverifyclient=yes
encryption=yes
bindaddr=192.168.1.10
bindport=5061
srvlookup=no
pedantic=yes
useragent=PBX
realm=pbx.example.com
promiscredir=no
allowoverlap=no
videosupport=no
trustrpid=no
allowtransfer=no
directmedia=no
nat=force_rport,comedia
externip=203.0.113.10
localnet=192.168.1.0/255.255.255.0
defaultexpiry=1800
maxexpiry=3600
minexpiry=300
qualify=yes
qualifyfreq=60
dtmfmode=rfc2833
disallow=all
allow=ulaw,alaw,g722,opus
maxcalls=20
rtptimeout=60
rtpholdtimeout=300
register => trunkuser:Xk9mQ2vLp7Zr4Nt8Ws3Yb6Hc@sip.provider.example.com/1001~3600

[transport-tls]
type=transport
protocol=tls
bind=192.168.1.10:5061
cert_file=/etc/asterisk/keys/pbx.crt
priv_key_file=/etc/asterisk/keys/pbx.key
ca_list_file=/etc/asterisk/keys/ca.crt
method=tlsv1_2
verify_client=yes

[1001]
type=peer
host=dynamic
secret=Qw7!zX2pL9mK4vN8sT3rY6bH
context=from-internal
transport=tls
encryption=yes
media_encryption=sdes
dtmfmode=rfc2833
nat=force_rport,comedia
qualify=yes
call-limit=2
deny=0.0.0.0/0.0.0.0
permit=192.168.1.0/255.255.255.0
disallow=all
allow=ulaw,alaw,g722

[1002]
type=endpoint
context=from-internal
transport=transport-tls
auth=1002-auth
aors=1002-aor
media_encryption=sdes
dtmfmode=rfc2833
allow_transfer=no
direct_media=no
acl=lan-only
disallow=all
allow=ulaw,alaw,g722,opus

[1002-auth]
type=auth
auth_type=userpass
username=phone-reception-02
password=Zx3#kM8qW5vN2pL7sT9rY4bH6

[1002-aor]
type=aor
max_contacts=1
remove_existing=yes
qualify_frequency=60
maximum_expiration=3600
default_expiration=1800
minimum_expiration=300

[lan-only]
type=acl
deny=0.0.0.0/0
permit=192.168.1.0/24

[provider-trunk]
type=peer
host=sip.provider.example.com
secret=Mn6$vB3nK9qW2xL8pT5rY7sH4
context=from-trunk
transport=tls
encryption=yes
media_encryption=sdes
insecure=no
call-limit=5
deny=0.0.0.0/0.0.0.0
permit=198.51.100.20/255.255.255.255
disallow=all
allow=ulaw,alaw

; ---- extensions.conf snippet ----
[from-internal]
exten => _1XXX,1,NoOp(Internal call)
 same => n,Set(TIMEOUT(absolute)=7200)
 same => n,Dial(PJSIP/${EXTEN},30)
 same => n,Hangup()
exten => _0[1-9]XXXXXXXXX,1,NoOp(National call)
 same => n,Set(TIMEOUT(absolute)=7200)
 same => n,Dial(PJSIP/provider-trunk/${EXTEN},60)
 same => n,Hangup()
exten => _011X.,1,Authenticate(864209)
 same => n,Set(TIMEOUT(absolute)=3600)
 same => n,Dial(PJSIP/provider-trunk/${EXTEN},60)
 same => n,Hangup()

[public-restricted]
exten => s,1,Hangup()

; ---- voicemail.conf snippet ----
[general]
attach=no
maxmsg=50
maxsecs=180

[default]
1001 => 864209,Reception,reception@example.com
1002 => 739154,Office,office@example.com

; ---- manager.conf snippet ----
[general]
enabled=yes
webenabled=no
bindaddr=127.0.0.1
port=5038

[monitoring]
secret=Hg5&tR8yU3iO6pA9sD2fG7jK4
deny=0.0.0.0/0.0.0.0
permit=127.0.0.1/255.255.255.255
read=call,reporting
write=call

; ---- rtp.conf snippet ----
[general]
rtpstart=10000
rtpend=10200
"""

MIXED = """
; Small office PBX, partly hardened. Firewall allows SIP only from LAN.
; No brute-force protection notes yet.
[general]
context=public-restricted
allowguest=no
alwaysauthreject=yes
transport=udp
bindaddr=192.168.1.10
bindport=5062
nat=force_rport,comedia
externip=203.0.113.10
localnet=192.168.1.0/255.255.255.0
defaultexpiry=1800
maxexpiry=3600
minexpiry=300
qualify=yes
dtmfmode=auto
disallow=all
allow=ulaw,alaw,g722
allowtransfer=no
directmedia=no
maxcalls=10
rtptimeout=60
rtpholdtimeout=300

[1001]
type=peer
host=dynamic
secret=Kx9mQ2vLp7Zr4Nt8W
context=from-internal
dtmfmode=auto
call-limit=2

[1002]
type=peer
host=dynamic
secret=Qw7zX2pL9mK4vN8sT3rY6
context=from-internal
call-limit=2

[provider-trunk]
type=peer
host=sip.provider.example.com
secret=Mn6vB3nK9qW2xL8pT5rY7sH
context=from-trunk
insecure=no
call-limit=5
deny=0.0.0.0/0.0.0.0
permit=198.51.100.20/255.255.255.255

[from-internal]
exten => _1XXX,1,Set(TIMEOUT(absolute)=7200)
 same => n,Dial(PJSIP/${EXTEN},30)

[default]
1001 => 864209,Reception,reception@example.com
"""

BAD = """
[general]
context=default
allowguest=yes
alwaysauthreject=no
auth_options_requests=no
auth_message_requests=no
transport=udp
tlsenable=no
encryption=no
bindaddr=0.0.0.0
bindport=5060
srvlookup=yes
pedantic=no
useragent=Asterisk
promiscredir=yes
allowoverlap=yes
videosupport=yes
trustrpid=yes
allowtransfer=yes
directmedia=yes
nat=yes
defaultexpiry=86400
maxexpiry=86400
minexpiry=10
qualify=no
dtmfmode=inband
allow=all
allow=h264,gsm
rtptimeout=0
register => trunk:1234@198.51.100.20

[anonymous]
type=friend
context=from-trunk
allow=all

[1001]
type=friend
host=dynamic
secret=1001
context=default
insecure=very
permit=0.0.0.0/0.0.0.0
call-limit=0
dtmfmode=inband
allow=all

[1002]
type=friend
host=dynamic
secret=password
context=from-trunk
allow=all

[1003]
type=peer
host=dynamic
context=default

[1004]
type=endpoint
context=from-trunk
media_encryption=no
max_contacts=20
remove_existing=no
webrtc=yes

[1004-aor]
type=aor
max_contacts=20
qualify_frequency=0
maximum_expiration=86400

[evil-identify]
type=identify
endpoint=1004
match=0.0.0.0/0

[provider-trunk]
type=peer
host=198.51.100.20
secret=123456
context=from-trunk
insecure=invite,port
permit=10.0.0.0/8

[from-internal]
exten => _X.,1,Dial(SIP/${EXTEN})
exten => _.,1,Dial(SIP/${EXTEN})
exten => _011X.,1,Dial(SIP/provider-trunk/${EXTEN})
exten => 9000,1,DISA(no-password,from-internal)
exten => 9001,1,System(echo hello)
exten => 9002,1,Transfer(SIP/1001)

[default]
include => from-internal
exten => s,1,Dial(SIP/${EXTEN})

[general]
attach=yes
maxmsg=999

[default]
1001 => 1234,Reception,reception@example.com
1002 => 1002,Office,office@example.com
1003 => 42,Sales,sales@example.com

[general]
enabled=yes
webenabled=yes
bindaddr=0.0.0.0

[admin]
secret=admin
permit=0.0.0.0/0.0.0.0
read=all,system,command
write=all,system,command

[general]
rtpstart=10000
rtpend=60000
"""

DEMO_CONFIGS = {"good": GOOD, "mixed": MIXED, "bad": BAD}
DEMO_NAMES = {"good": "Demo: hardened PBX", "mixed": "Demo: mixed PBX",
              "bad": "Demo: exposed PBX"}


def run_demo(key):
    if key not in DEMO_CONFIGS:
        return None
    result = audit_text(DEMO_CONFIGS[key], DEMO_NAMES[key])
    result["demo_key"] = key
    return result
