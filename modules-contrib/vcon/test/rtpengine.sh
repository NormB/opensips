#!/bin/bash
# The vcon module with a real rtpengine and rtpengine-recording (README 14):
# the script hands $vcon(rtpengine) to rtpengine_offer(), the recording
# daemon writes <uuid>-mix.wav and reports it to the module's receiver, and
# the vCon must reference exactly that file.
#
# Runs a private rtpengine pair: kernel table 1 (only the /proc recording
# interface is used), no netfilter chain, its own ports and directories, no
# config file (--xtables with an empty chain: rtpengine creates the table
# itself and installs no firewall rule).  A running system rtpengine is left alone.  Needs sudo, the
# rtpengine kernel module, sipp built with pcap support and the rtpengine
# module built in this tree (pcap playback needs a raw socket, so sipp runs
# as root too).  Exits 77 (skipped) when something is missing.
set -u
. "$(dirname "$0")/lib.sh"

TABLE=${E2E_RTPENGINE_TABLE:-1}
NG_PORT=$((PORT + 10))
MEDIA_PORT=$((PORT + 20))
RTP_MIN=$((PORT + 140))
RTP_MAX=$((PORT + 239))
PCAP=${E2E_PCAP:-$TOP/../../sipp-git/pcap/g711a.pcap}
TOKEN='rtpe-e2e-token'

skip() { echo "SKIP: $1"; trap - EXIT; rm -rf "$WORK"; exit 77; }
sudo -n true 2>/dev/null || skip "needs passwordless sudo"
[ -w /proc/rtpengine/control ] || sudo -n test -e /proc/rtpengine/control || skip "rtpengine kernel module not loaded"
[ -e "/proc/rtpengine/$TABLE" ] && skip "kernel table $TABLE is in use"
command -v rtpengine > /dev/null && command -v rtpengine-recording > /dev/null || skip "rtpengine not installed"
[ -f "$TOP/modules/rtpengine/rtpengine.so" ] || skip "modules/rtpengine not built"
[ -f "$PCAP" ] || skip "no pcap at $PCAP (set E2E_PCAP)"

RTPE_PIDS=
rtpe_cleanup() {
	local p
	for p in $RTPE_PIDS; do sudo -n kill "$p" 2>/dev/null; done
	sleep 1
	for p in $RTPE_PIDS; do sudo -n kill -9 "$p" 2>/dev/null; done
	[ -e "/proc/rtpengine/$TABLE" ] && echo "del $TABLE" | sudo -n tee /proc/rtpengine/control > /dev/null
	[ -z "${KEEP_WORK:-}" ] && sudo -n rm -rf "$WORK/rspool" "$WORK/media"
	cleanup
}
trap rtpe_cleanup EXIT

mkdir -p "$WORK/spool" "$WORK/media" "$WORK/rspool"
sed "s|@PCAP@|$PCAP|g" "$HERE/sipp/uac-rtp.xml" > "$WORK/uac-rtp.xml"

sudo -n rtpengine --config-file=none -f -E --log-level=6 --table="$TABLE" --nftables-chain= --xtables \
	--interface=127.0.0.1 --listen-ng="127.0.0.1:$NG_PORT" \
	--port-min="$RTP_MIN" --port-max="$RTP_MAX" --delete-delay=0 \
	--recording-dir="$WORK/rspool" --recording-method=proc > "$WORK/rtpengine.log" 2>&1 &
sleep 1
sudo -n rtpengine-recording --config-file=none -f -E --log-level=6 --table="$TABLE" \
	--spool-dir="$WORK/rspool" --output-dir="$WORK/media" --output-format=wav \
	--output-mixed --output-chmod=0644 \
	--notify-uri="http://127.0.0.1:$HTTP_PORT/vcon/notify?token=$TOKEN" \
	> "$WORK/recording.log" 2>&1 &
sleep 1
RTPE_PIDS=$(pgrep -f "[r]tpengine.*--listen-ng=127.0.0.1:$NG_PORT"; pgrep -f "[r]tpengine-recording.*--spool-dir=$WORK/rspool")
[ -e "/proc/rtpengine/$TABLE" ] || { echo "rtpengine did not start:"; tail -5 "$WORK/rtpengine.log"; exit 1; }

ROUTES='
loadmodule "rtpengine.so"
modparam("rtpengine", "rtpengine_sock", "udp:127.0.0.1:'"$NG_PORT"'")
loadmodule "httpd.so"
modparam("httpd", "ip", "127.0.0.1")
modparam("httpd", "port", '"$HTTP_PORT"')

route {
	if (has_totag()) {
		if (loose_route() || match_dialog()) {
			if (is_method("BYE"))
				rtpengine_delete();
			t_relay();
		}
		exit;
	}
	if (is_method("INVITE")) {
		record_route();
		vcon_start();
		rtpengine_offer("$vcon(rtpengine)");
		t_on_reply("sdp");
		$du = "sip:127.0.0.1:'"$UAS_PORT"'";
		t_relay();
	}
}

onreply_route[sdp] {
	if (has_body("application/sdp"))
		rtpengine_answer();
}

event_route[E_VCON_READY] {
	xlog("E2E-READY uuid=$param(uuid) media_status=$param(media_status)\n");
}
'
PARAMS="
modparam(\"vcon\", \"spool_dir\", \"$WORK/spool\")
modparam(\"vcon\", \"media_dir\", \"$WORK/media\")
modparam(\"vcon\", \"media_url_base\", \"https://media.example.com/rec/\")
modparam(\"vcon\", \"notify_token\", \"$TOKEN\")
modparam(\"vcon\", \"media_wait\", 20)
modparam(\"vcon\", \"uuid_domain\", \"proxy-1.example.com\")
"

echo "== real rtpengine: mixed WAV, completion by notify-uri"
start_opensips "$PARAMS $ROUTES" || finish
uas uas-answer.xml 1
T0=$(date +%s.%N)
timeout 40 sudo -n sipp 127.0.0.1:"$PORT" -sf "$WORK/uac-rtp.xml" -s media -i 127.0.0.1 -p "$UAC_PORT" \
	-mi 127.0.0.1 -mp "$MEDIA_PORT" -m 1 -d 6000 -timeout 30 -timeout_error \
	-trace_err -error_file "$WORK/uac-err.log" > /dev/null 2>&1
check "call with media completes" [ $? -eq 0 ]
check "a vCon is written" wait_vcon 1 20
F=$(ls "$WORK/spool"/*.vcon 2>/dev/null | head -1)
U=$(basename "${F:-x}" .vcon)
check "the recorder wrote the file the module named" [ -f "$WORK/media/$U-mix.wav" ]
H=$(python3 -I -c 'import base64, hashlib, sys; print("sha512-" + base64.urlsafe_b64encode(hashlib.sha512(open(sys.argv[1], "rb").read()).digest()).rstrip(b"=").decode())' "$WORK/media/$U-mix.wav" 2>/dev/null)
check "the vCon references it, hash and all" vcon_assert "$F" \
	"v['dialog'][0]['type'] == 'recording'" \
	"v['dialog'][0]['url'] == 'https://media.example.com/rec/$U-mix.wav'" \
	"v['dialog'][0]['content_hash'] == '$H'" \
	"v['dialog'][0]['parties'] == [0, 1]" \
	"3.5 <= v['dialog'][0]['duration'] <= 6.5" \
	"'attachments' not in v"
check "the recording starts inside the call" vcon_assert "$F" \
	"abs(__import__('datetime').datetime.fromisoformat(v['dialog'][0]['start'].replace('Z', '+00:00')).timestamp() - $T0) < 5"
check "one notice, accepted" [ "$(vstat notify_accepted)/$(vstat notify_rejected)" = "1/0" ]
check "E_VCON_READY says ok" grep -q "E2E-READY uuid=$U media_status=ok" "$WORK/opensips.log"
check "no crash in the log" log_clean
stop_opensips
finish
