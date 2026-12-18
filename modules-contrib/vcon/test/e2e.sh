#!/bin/bash
# End-to-end tests of the vcon module (README section 14), run against the
# OpenSIPS binary and vcon.so built in this tree.  Needs sipp and python3
# with jsonschema.
set -u
. "$(dirname "$0")/lib.sh"

mkdir -p "$WORK/spool" "$WORK/media"

ROUTES='
route {
	if (has_totag()) {
		if (loose_route() || match_dialog()) {
			if (is_method("BYE") && $vcon(uuid) != NULL) {
				# the BYE ended the dialog: a no-media call is written,
				# and released, while this script still runs
				usleep(300000);
				xlog("E2E-BYE uuid=$vcon(uuid) state=$vcon(state)\n");
			}
			t_relay();
		}
		exit;
	}
	if (is_method("INVITE")) {
		record_route();
		if ($rU == "twice") {
			vcon_start("no-media");
			vcon_start("no-media");
			t_reply(403, "rc=$retcode");
			exit;
		}
		if ($rU == "stateless") {
			# a dialog that never gets a transaction
			vcon_start("no-media");
			sl_send_reply(403, "stateless");
			exit;
		}
		if ($rU == "nomedia" || $rU == "busy" || $rU == "spoolfull")
			vcon_start("no-media");
		if ($rU =~ "^media")
			vcon_start();
		if ($rU =~ "^inline")
			vcon_start("inline");
		if ($rU =~ "^single")
			vcon_start("media=single");
		if ($rU == "plain")
			create_dialog();
		$du = "sip:127.0.0.1:'"$UAS_PORT"'";
		t_relay();
	}
}

event_route[E_VCON_READY] {
	xlog("E2E-READY uuid=$param(uuid) media_status=$param(media_status) path=$param(path)\n");
}
'

PARAMS="
modparam(\"vcon\", \"spool_dir\", \"$WORK/spool\")
modparam(\"vcon\", \"media_dir\", \"$WORK/media\")
modparam(\"vcon\", \"server_id\", \"proxy-1.example.com\")
modparam(\"vcon\", \"uuid_domain\", \"proxy-1.example.com\")
"

echo "== 1. configuration"
check "start refused without spool_dir" \
	start_refused "modparam(\"vcon\", \"media_dir\", \"$WORK/media\") $ROUTES" "spool_dir is required"
check "start refused with an http:// media_url_base (core-05 2.4.1)" \
	start_refused "$PARAMS modparam(\"vcon\", \"media_url_base\", \"http://media.example.com/\") $ROUTES" \
	"media_url_base must start with https://"
check "start refused with an unknown rtpengine_output" \
	start_refused "$PARAMS modparam(\"vcon\", \"rtpengine_output\", \"stereo\") $ROUTES" \
	"rtpengine_output must be mixed or single"
LONG=/tmp/$(printf 'd%.0s' $(seq 1 600))
check "start refused with a spool_dir too long for its paths" \
	start_refused "modparam(\"vcon\", \"spool_dir\", \"$LONG\") $ROUTES" "spool_dir is too long"
check "a complete cfg is accepted" cfg_check "$PARAMS $ROUTES"

echo "== 2. answered call, signaling only (no-media)"
start_opensips "$PARAMS $ROUTES" || finish
uas uas-answer.xml 1
check "call completes" uac nomedia 500
check "a vCon is written" wait_vcon 1 5
F=$(ls "$WORK/spool"/*.vcon 2>/dev/null | head -1)
check "it is core-05 and states the call" vcon_assert "$F" \
	"v['vcon'] == '0.5.0'" \
	"v['parties'][1]['sip'] == 'sip:nomedia@example.com'" \
	"v['parties'][2] == {'type': 'organization', 'name': 'proxy-1.example.com'}" \
	"v['dialog'][0]['type'] == 'recording' and 'url' not in v['dialog'][0] and 'body' not in v['dialog'][0]" \
	"v['dialog'][0]['parties'] == [0, 1]" \
	"v['dialog'][0]['sip_call_id'] and v['dialog'][0]['sip_from_tag'] and v['dialog'][0]['sip_to_tag']" \
	"v['attachments'][0]['body'] == {'status': 'not_recorded', 'reason': 'no-media requested'}" \
	"v['sessions'][0]['duration'] >= 0.4" \
	"v['parties'][0]['name'] == 'Alice \"A\" Smith' and v['parties'][0]['validation'] == 'none'" \
	"v['parties'][0]['tel'] == '+15551230001' and v['parties'][0]['sip'] == 'sip:+15551230001@example.com'" \
	"v['parties'][1]['name'] == 'Bob'" \
	"v['sessions'][0]['session_id']['local'] == 'ab30317f1a784dc48ff824d0d3715d86'"
check "file is named after its uuid" bash -c "[ \"\$(basename '$F' .vcon)\" = \"\$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[\"uuid\"])' '$F')\" ]"
check "the uuid is version 8 (core-05 4.1.2)" vcon_assert "$F" "v['uuid'][14] == '8' and v['uuid'][19] in '89ab'"
check "no temporary file left behind" bash -c "[ -z \"\$(ls -A '$WORK/spool/.tmp' 2>/dev/null)\" ]"
check "\$vcon once the vCon is written: same uuid, state done" \
	grep -q "E2E-BYE uuid=$(basename "$F" .vcon) state=done" "$WORK/opensips.log"
check "E_VCON_READY raised with the path" grep -q "E2E-READY uuid=$(basename "$F" .vcon) media_status=not_recorded path=$F" "$WORK/opensips.log"

echo "== 3. failed call (486)"
uas uas-busy.xml 1
uac busy 500
check "a second vCon is written" wait_vcon 2 5
F2=$(ls -t "$WORK/spool"/*.vcon | head -1)
check "it is an incomplete dialog, busy, caller only" vcon_assert "$F2" \
	"v['dialog'][0]['type'] == 'incomplete'" \
	"v['dialog'][0]['disposition'] == 'busy'" \
	"v['dialog'][0]['parties'] == 0" \
	"'attachments' not in v"

echo "== 4. a dialog without vcon_start writes nothing"
uas uas-answer.xml 1
check "call completes" uac plain 300
sleep 1
check "still two vCons" bash -c "[ \$(ls '$WORK/spool'/*.vcon | wc -l) -eq 2 ]"

echo "== 5. vcon_start twice on one call returns -2"
R=$(python3 -I - "$PORT" <<'PY'
import socket, sys, uuid
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(3)
lp, ci = s.getsockname()[1], uuid.uuid4().hex
m = (f'INVITE sip:twice@127.0.0.1:{port} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{lp};branch=z9hG4bK{ci}\r\n'
     f'From: <sip:e2e@127.0.0.1>;tag={ci[:8]}\r\nTo: <sip:twice@127.0.0.1>\r\nCall-ID: {ci}\r\n'
     f'CSeq: 1 INVITE\r\nContact: <sip:e2e@127.0.0.1:{lp}>\r\nMax-Forwards: 70\r\n'
     f'Content-Length: 0\r\n\r\n')
s.sendto(m.encode(), ('127.0.0.1', port))
while True:
    try:
        line = s.recv(65535).decode(errors='replace').split('\r\n', 1)[0]
    except socket.timeout:
        print('-'); break
    if not line.startswith('SIP/2.0 1'):
        print(line); break
PY
)
check "second vcon_start on one call returns -2 (got: $R)" [ "$R" = "SIP/2.0 403 rc=-2" ]

echo "== 6. statistics and MI"
check "started counts every vcon_start that succeeded" [ "$(vstat started)" = "3" ]
check "the refused call is written too (failed)" wait_vcon 3 5
check "written counts written vCons" [ "$(vstat written)" = "3" ]
L=$(mi vcon_list)
check "vcon_list answers" bash -c "echo '$L' | grep -q '\"result\"'"

check "no crash in the log" log_clean
stop_opensips

echo "== 7. the completion receiver needs httpd"
check "start refused with notify_token but no httpd" \
	start_refused "$PARAMS modparam(\"vcon\", \"notify_token\", \"t0k3n\") $ROUTES" \
	"notify_token needs the httpd module"

TOKEN='e2e-t0k3n-with/odd+chars'
PARAMS2="$PARAMS
loadmodule \"httpd.so\"
modparam(\"httpd\", \"ip\", \"127.0.0.1\")
modparam(\"httpd\", \"port\", $HTTP_PORT)
modparam(\"vcon\", \"notify_token\", \"$TOKEN\")
modparam(\"vcon\", \"media_url_base\", \"https://media.example.com/rec/\")
modparam(\"vcon\", \"media_wait\", 4)
modparam(\"vcon\", \"complete_retries\", 2)
modparam(\"vcon\", \"single_settle\", 1)
"
rm -f "$WORK/spool"/*.vcon
start_opensips "$PARAMS2 $ROUTES" || finish
TOKEN_Q=$(python3 -I -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$TOKEN")

# notify <uuid-or-metadata> <file name> [extra curl args...]: print the HTTP code
notify() {
	local meta=$1 name=$2; shift 2
	case "$meta" in *:*) ;; *) meta="vcon:$meta" ;; esac
	curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
		-H "X-Recording-Call-Metadata: $meta" -H "X-Recording-File-Name: $name" \
		-H "X-Recording-Kind: mixed" -H "X-Recording-Stream-Start-Time: 1797519603.900000" \
		"$@" "http://127.0.0.1:$HTTP_PORT/vcon/notify?token=$TOKEN_Q"
}

# call_bg <user> <ms>: place a call in the background (pid in CALL_PID)
call_bg() {
	uas uas-answer.xml 1
	uac "$1" "$2" &
	CALL_PID=$!
}

# active_uuid: the UUID of the one call in state active
active_uuid() {
	local i=0 u=
	while [ $i -lt 50 ]; do
		u=$(json_get "$(mi vcon_list)" "next((c['uuid'] for c in r['result'] if c['state']=='active'), '')")
		[ -n "$u" ] && { echo "$u"; return 0; }
		sleep 0.1; i=$((i+1))
	done
	return 1
}

latest() { ls -t "$WORK/spool"/*.vcon 2>/dev/null | head -1; }

echo "== 8. mixed recording reported by notice, after the BYE"
call_bg media1 800
U=$(active_uuid)
check "the call is tracked" [ -n "$U" ]
H=$(python3 -I "$HERE/mkwav.py" "$WORK/media/$U-mix.wav" --ms 1500)
wait "$CALL_PID"
check "rtpengine-style notice accepted" [ "$(notify "$U" "$U-mix.wav")" = "200" ]
check "a vCon is written" wait_vcon 1 5
F=$(latest)
check "it references the file by https URL and hash" vcon_assert "$F" \
	"v['dialog'][0]['url'] == 'https://media.example.com/rec/$U-mix.wav'" \
	"v['dialog'][0]['content_hash'] == '$H'" \
	"v['dialog'][0]['mediatype'] == 'audio/x-wav'" \
	"v['dialog'][0]['filename'] == '$U-mix.wav'" \
	"v['dialog'][0]['duration'] == 1.5" \
	"v['dialog'][0]['start'] == '2026-12-17T15:00:03.900Z'" \
	"v['dialog'][0]['parties'] == [0, 1]" \
	"'attachments' not in v"
check "E_VCON_READY says ok" grep -q "E2E-READY uuid=$U media_status=ok" "$WORK/opensips.log"

echo "== 9. the receiver refuses what it must"
call_bg media2 1500
U=$(active_uuid)
python3 -I "$HERE/mkwav.py" "$WORK/media/$U-mix.wav" > /dev/null
check "wrong token: 403" [ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-Recording-Call-Metadata: vcon:$U" -H "X-Recording-File-Name: $U-mix.wav" "http://127.0.0.1:$HTTP_PORT/vcon/notify?token=wrong")" = "403" ]
check "no token: 403" [ "$(curl -s -o /dev/null -w '%{http_code}' -H "X-Recording-Call-Metadata: vcon:$U" -H "X-Recording-File-Name: $U-mix.wav" "http://127.0.0.1:$HTTP_PORT/vcon/notify")" = "403" ]
check "token as a prefix: 403" [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/vcon/notify?token=${TOKEN_Q}x")" = "403" ]
check "rejections counted" [ "$(vstat notify_rejected)" = "3" ]
check "unknown uuid: 200, ignored" [ "$(notify 01a28484-69fb-8000-826e-31e807de07dc 01a28484-69fb-8000-826e-31e807de07dc-mix.wav)" = "200" ]
check "path in the name: ignored" [ "$(notify "$U" "../$U-mix.wav")" = "200" ]
check "collision suffix: ignored" [ "$(notify "$U" "$U-mix-1.wav")" = "200" ]
check "another call's uuid in the name: ignored" [ "$(notify "$U" "01a28484-69fb-8000-826e-31e807de07dc-mix.wav")" = "200" ]
check "two different vcon keys: ignored" [ "$(notify "vcon:$U|vcon:01a28484-69fb-8000-826e-31e807de07dc" "$U-mix.wav")" = "200" ]
check "no metadata: ignored" [ "$(notify "other:x" "$U-mix.wav")" = "200" ]
check "ignores counted" [ "$(vstat notify_ignored)" = "6" ]
check "the call has no file yet" [ "$(json_get "$(mi vcon_list)" "[c['files'] for c in r['result'] if c['uuid']=='$U'][0]")" = "0" ]
echo "== 10. a notice before the BYE is kept, not completed"
check "notice during the call accepted" [ "$(notify "$U" "$U-mix.wav")" = "200" ]
check "a repeated notice (rtpengine retry) is not a second file" [ "$(notify "$U" "$U-mix.wav")" = "200" ]
check "still active with one file" [ "$(json_get "$(mi vcon_list)" "[(c['state'], c['files']) for c in r['result'] if c['uuid']=='$U'][0]")" = "('active', 1)" ]
check "nothing written before the BYE" [ ! -e "$WORK/spool/$U.vcon" ]
wait "$CALL_PID"
check "written once the call ends" wait_vcon 2 5
check "with its media" vcon_assert "$WORK/spool/$U.vcon" "'url' in v['dialog'][0]"
check "a late notice for a written call is ignored" [ "$(notify "$U" "$U-mix.wav")" = "200" ]

echo "== 11. inline media"
call_bg inline1 300
U=$(active_uuid)
H=$(python3 -I "$HERE/mkwav.py" "$WORK/media/$U-mix.wav" --ms 250 --channels 2)
wait "$CALL_PID"
notify "$U" "$U-mix.wav" > /dev/null
check "a vCon is written" wait_vcon 3 5
check "the body is the file, base64url, unpadded" vcon_assert "$WORK/spool/$U.vcon" \
	"v['dialog'][0]['encoding'] == 'base64url' and '=' not in v['dialog'][0]['body']" \
	"'url' not in v['dialog'][0]" \
	"v['dialog'][0]['content_hash'] == '$H'" \
	"__import__('base64').urlsafe_b64decode(v['dialog'][0]['body'] + '=' * (-len(v['dialog'][0]['body']) % 4)) == open('$WORK/media/$U-mix.wav', 'rb').read()" \
	"v['dialog'][0]['parties'] == [[0, 1], [0, 1]]"

echo "== 12. media that never becomes usable is reported missing, never truncated"
call_bg media3 300
U=$(active_uuid)
python3 -I "$HERE/mkwav.py" "$WORK/media/$U-mix.wav" --chop 200 > /dev/null
wait "$CALL_PID"
notify "$U" "$U-mix.wav" > /dev/null
check "a truncated WAV is retried, then written as missing" wait_vcon 4 8
check "with the reason in the media_status attachment" vcon_assert "$WORK/spool/$U.vcon" \
	"v['dialog'][0]['type'] == 'recording' and 'url' not in v['dialog'][0]" \
	"v['attachments'][0]['body'] == {'status': 'missing', 'reason': 'media file incomplete'}"
check "the same reason in the log" grep -q "vCon $U written without media: media file incomplete" "$WORK/opensips.log"
check "E_VCON_READY says missing" grep -q "E2E-READY uuid=$U media_status=missing" "$WORK/opensips.log"

call_bg media4 300
U=$(active_uuid)
ln -s /etc/passwd "$WORK/media/$U-mix.wav"
wait "$CALL_PID"
notify "$U" "$U-mix.wav" > /dev/null
check "a symlink is refused" wait_vcon 5 5
check "  as not a regular file" vcon_assert "$WORK/spool/$U.vcon" \
	"v['attachments'][0]['body']['reason'] == 'media file is not a regular file'" \
	"'root:' not in open('$WORK/spool/$U.vcon').read()"

call_bg media5 300
U=$(active_uuid)
wait "$CALL_PID"
check "no notice at all: written as missing after media_wait" wait_vcon 6 8
check "  with that reason" vcon_assert "$WORK/spool/$U.vcon" \
	"v['attachments'][0]['body']['reason'] == 'media did not arrive within media_wait'"

echo "== 13. per-stream (single) output"
call_bg single1 300
U=$(active_uuid)
FT=$(json_get "$(mi vcon_list)" "[c['from_tag'] for c in r['result'] if c['uuid']=='$U'][0]")
python3 -I "$HERE/mkwav.py" "$WORK/media/$U-0a1b2c3d.wav" > /dev/null
python3 -I "$HERE/mkwav.py" "$WORK/media/$U-deadbeef.wav" > /dev/null
wait "$CALL_PID"
check "stream notices accepted" [ "$(notify "$U" "$U-0a1b2c3d.wav" -H 'X-Recording-Kind: single' -H "X-Recording-Tag: $FT")" = "200" ]
check "  second stream" [ "$(notify "$U" "$U-deadbeef.wav" -H 'X-Recording-Kind: single')" = "200" ]
check "complete after single_settle" wait_vcon 7 6
check "two recording dialogs: the caller's stream attributed, the other not" vcon_assert "$WORK/spool/$U.vcon" \
	"len(v['dialog']) == 2 and all(d['type'] == 'recording' for d in v['dialog'])" \
	"sorted(str(d.get('parties')) for d in v['dialog']) == ['0', 'None']" \
	"v['sessions'][0]['dialog'] == [0, 1]"

echo "== 14. MI vcon_media"
call_bg media6 300
U=$(active_uuid)
H=$(python3 -I "$HERE/mkwav.py" "$WORK/media/$U-mix.wav")
wait "$CALL_PID"
R=$(mi vcon_media "{\"uuid\":\"$U\",\"file\":\"$U-mix.wav\"}")
check "accepted" bash -c "echo '$R' | grep -q '\"result\"'"
check "a vCon is written with the file" wait_vcon 8 5
check "  hash matches" vcon_assert "$WORK/spool/$U.vcon" "v['dialog'][0]['content_hash'] == '$H'"
R=$(mi vcon_media "{\"uuid\":\"$U\",\"file\":\"/etc/passwd\"}")
check "a bad name is an MI error" bash -c "echo '$R' | grep -q '\"error\"'"


echo "== 15. an MP3 is complete only once its size holds for a second"
call_bg media7 300
U=$(active_uuid)
printf 'ID3\003\000\000\000\000\000\000first-part' > "$WORK/media/$U-mix.mp3"
wait "$CALL_PID"
notify "$U" "$U-mix.mp3" > /dev/null
sleep 0.4
printf 'second-part-the-recorder-was-still-writing' >> "$WORK/media/$U-mix.mp3"
H=$(python3 -I -c 'import base64, hashlib, sys; print("sha512-" + base64.urlsafe_b64encode(hashlib.sha512(open(sys.argv[1], "rb").read()).digest()).rstrip(b"=").decode())' "$WORK/media/$U-mix.mp3")
check "a vCon is written" wait_vcon 9 6
check "  hashing the finished file, not the first look at it" vcon_assert "$WORK/spool/$U.vcon" \
	"v['dialog'][0]['mediatype'] == 'audio/x-mp3'" \
	"v['dialog'][0]['content_hash'] == '$H'"
check "media_ok and media_missing counted" [ "$(vstat media_ok)/$(vstat media_missing)" = "6/3" ]
check "no crash in the log" log_clean
stop_opensips

echo "== 16. a restart between the BYE and the notice loses nothing (README 11)"
start_opensips "$PARAMS2 $ROUTES" || finish
call_bg media8 300
U=$(active_uuid)
wait "$CALL_PID"
J="$WORK/spool/.pending/$U.journal"
i=0; while [ ! -f "$J" ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done
check "the waiting call is journaled" [ -f "$J" ]
stop_opensips
check "the journal survives the stop" [ -f "$J" ]
printf 'vcon-pending 1\nuuid \\\0garbage\n' > "$WORK/spool/.pending/01a28484-69fb-8000-826e-31e807de07dc.journal"
ln -s "$J" "$WORK/spool/.pending/01a28484-69fb-8000-826e-31e807de07dd.journal"
printf 'vcon-pending 1\n' > "$WORK/spool/.pending/not-a-uuid.journal"
start_opensips "$PARAMS2 $ROUTES" || finish
check "only the real journal is restored, waiting for media" \
	[ "$(json_get "$(mi vcon_list)" "[(c['uuid'], c['state']) for c in r['result']]")" = "[('$U', 'waiting_media')]" ]
check "the bad journals are reported" [ "$(grep -c 'ignoring journal' "$WORK/opensips.log")" = "3" ]
H=$(python3 -I "$HERE/mkwav.py" "$WORK/media/$U-mix.wav")
check "the recorder's retried notice finds the call" [ "$(notify "$U" "$U-mix.wav")" = "200" ]
check "a vCon is written" wait_vcon 10 5
check "  with the call as it was before the restart" vcon_assert "$WORK/spool/$U.vcon" \
	"v['dialog'][0]['content_hash'] == '$H'" \
	"v['parties'][0]['name'] == 'Alice \"A\" Smith'" \
	"v['parties'][1]['sip'] == 'sip:media8@example.com'" \
	"v['sessions'][0]['session_id']['local'] == 'ab30317f1a784dc48ff824d0d3715d86'" \
	"v['dialog'][0]['sip_to_tag'] != ''" \
	"v['sessions'][0]['duration'] >= 0.3"
check "the journal is removed" [ ! -e "$J" ]
check "the bad journals are left for the operator" [ -f "$WORK/spool/.pending/not-a-uuid.journal" ]
check "no crash in the log" log_clean
stop_opensips

echo "== 17. no call is lost or left behind"
start_opensips "$PARAMS2 $ROUTES" || finish
uac stateless 300
check "a call answered statelessly is written (its dialog never had a transaction)" wait_vcon 11 5
check "  and leaves nothing behind in the call table" \
	[ "$(json_get "$(mi vcon_list)" "len(r['result'])")" = "0" ]
chmod 0555 "$WORK/spool/.tmp"
uas uas-answer.xml 1
check "call completes" uac spoolfull 300
sleep 1.5
check "a spool that cannot take the vCon writes nothing ..." [ "$(ls "$WORK/spool"/*.vcon | wc -l)" = "11" ]
check "  ... says so ..." grep -q "cannot create $WORK/spool/.tmp/" "$WORK/opensips.log"
check "  ... and keeps the call" \
	[ "$(json_get "$(mi vcon_list)" "[c['state'] for c in r['result']]")" = "['ready']" ]
chmod 0755 "$WORK/spool/.tmp"
check "once the spool recovers, the vCon is written" wait_vcon 12 10
check "  and the call is released" [ "$(json_get "$(mi vcon_list)" "len(r['result'])")" = "0" ]
call_bg nomedia 3000
check "a call is in progress" active_uuid
stop_opensips
wait "$CALL_PID" 2>/dev/null
check "stopping with a call in progress is clean" log_clean

finish
