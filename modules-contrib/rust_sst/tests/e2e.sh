#!/bin/bash
#
# rust_sst with real calls through a 4-worker OpenSIPS.
#
#  1. A UAC without timers: the proxy adds Session-Expires to the INVITE
#     (from the account's policy), and the dialog gets the long no-timer
#     lifetime.
#  2. A UAC with timers and a UAS without: the 200 OK reaching the UAC
#     carries Session-Expires ...;refresher=uac and Require: timer, the
#     dialog lifetime is the interval, and a re-INVITE counts as a refresh.
#     sst_show (MI process) and sst_status()/sst_stats() (workers) see it.
#  3. sst_reload() reloads the policies for every worker.
#  4. A 422 with Min-SE teaches the destination's minimum (adaptive_min_se):
#     the next INVITE there asks for it.
#  5. A UAS that answers with Require: timer but no Session-Expires: only
#     the Session-Expires the proxy adds counts in headers_inserted.
#  6. sst_check()/sst_update() with an explicit Min-SE below 90 use 90.
#
# Needs: make all, the contrib build of rust_sst, sipp.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

UAS_TIMER=$((PORT + 1))   # handles a re-INVITE
UAS_PLAIN=$((PORT + 2))   # SIPp's built-in UAS
UAS_422=$((PORT + 3))     # answers 422 Min-SE: 3600
UAC_PORT=$((PORT + 4))
UAS_REQ=$((PORT + 6))     # Require: timer, but no Session-Expires

printf '# account,interval,min_se,refresher\nsipp,600,90,uas\n' > "$WORK/policies.csv"

hdr_block='Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: timer <sip:timer@[local_ip]:[local_port]>;tag=[pid]SIPpTag00[call_number]'

cat > "$WORK/uac_timer.xml" <<EOF
<?xml version="1.0" encoding="ISO-8859-1" ?>
<scenario name="UAC with session timers and a refresh">
  <send retrans="500"><![CDATA[
INVITE sip:[service]@[remote_ip]:[remote_port] SIP/2.0
$hdr_block
To: <sip:[service]@[remote_ip]:[remote_port]>
Call-ID: [call_id]
CSeq: 1 INVITE
Contact: <sip:timer@[local_ip]:[local_port]>
Max-Forwards: 70
Supported: timer
Session-Expires: 1800
Content-Length: 0

]]></send>
  <recv response="100" optional="true"/>
  <recv response="180" optional="true"/>
  <recv response="200" rrs="true">
    <action>
      <ereg regexp="^ *1800;refresher=uac" search_in="hdr" header="Session-Expires:" check_it="true" assign_to="se"/>
      <ereg regexp="timer" search_in="hdr" header="Require:" check_it="true" assign_to="rq"/>
    </action>
  </recv>
  <send><![CDATA[
ACK [next_url] SIP/2.0
$hdr_block
[last_To:]
[routes]
Call-ID: [call_id]
CSeq: 1 ACK
Max-Forwards: 70
Content-Length: 0

]]></send>
  <pause milliseconds="1000"/>
  <send retrans="500"><![CDATA[
INVITE [next_url] SIP/2.0
$hdr_block
[last_To:]
[routes]
Call-ID: [call_id]
CSeq: 2 INVITE
Contact: <sip:timer@[local_ip]:[local_port]>
Max-Forwards: 70
Supported: timer
Session-Expires: 1800;refresher=uac
Content-Length: 0

]]></send>
  <recv response="100" optional="true"/>
  <recv response="200"/>
  <send><![CDATA[
ACK [next_url] SIP/2.0
$hdr_block
[last_To:]
[routes]
Call-ID: [call_id]
CSeq: 2 ACK
Max-Forwards: 70
Content-Length: 0

]]></send>
  <pause milliseconds="3000"/>
  <send retrans="500"><![CDATA[
BYE [next_url] SIP/2.0
$hdr_block
[last_To:]
[routes]
Call-ID: [call_id]
CSeq: 3 BYE
Max-Forwards: 70
Content-Length: 0

]]></send>
  <recv response="200"/>
  <Reference variables="se,rq"/>
</scenario>
EOF

reply() { # reply <code> <reason> [extra header line]
	cat <<EOF
  <send><![CDATA[
SIP/2.0 $1 $2
[last_Via:]
[last_From:]
[last_To:];tag=[pid]SIPpTag01[call_number]
[last_Call-ID:]
[last_CSeq:]
[last_Record-Route:]
Contact: <sip:[local_ip]:[local_port]>
${3:+$3
}Content-Length: 0

]]></send>
EOF
}

{
	echo '<?xml version="1.0" encoding="ISO-8859-1" ?>'
	echo '<scenario name="UAS without timers, takes a re-INVITE">'
	echo '  <recv request="INVITE" crlf="true"/>'
	reply 180 Ringing
	reply 200 OK
	echo '  <recv request="ACK"/>'
	echo '  <recv request="INVITE"/>'
	reply 200 OK
	echo '  <recv request="ACK"/>'
	echo '  <recv request="BYE"/>'
	reply 200 OK
	echo '</scenario>'
} > "$WORK/uas_timer.xml"

{
	echo '<?xml version="1.0" encoding="ISO-8859-1" ?>'
	echo '<scenario name="UAS demanding a longer session interval">'
	echo '  <recv request="INVITE"/>'
	reply 422 'Session Interval Too Small' 'Min-SE: 3600'
	echo '  <recv request="ACK"/>'
	echo '</scenario>'
} > "$WORK/uas_422.xml"

{
	echo '<?xml version="1.0" encoding="ISO-8859-1" ?>'
	echo '<scenario name="UAS that requires timer but sends no Session-Expires">'
	echo '  <recv request="INVITE" crlf="true"/>'
	reply 200 OK 'Require: timer'
	echo '  <recv request="ACK"/>'
	echo '  <recv request="INVITE"/>'
	reply 200 OK 'Require: timer'
	echo '  <recv request="ACK"/>'
	echo '  <recv request="BYE"/>'
	reply 200 OK
	echo '</scenario>'
} > "$WORK/uas_req.xml"

start_opensips "
loadmodule \"rr.so\"
loadmodule \"sipmsgops.so\"
loadmodule \"dialog.so\"
loadmodule \"$(contrib_so rust_sst)\"
modparam(\"rust_sst\", \"default_interval\", 1800)
modparam(\"rust_sst\", \"policies_file\", \"$WORK/policies.csv\")
modparam(\"rust_sst\", \"adaptive_min_se\", 1)

route {
	if (has_totag()) {
		if (!loose_route()) {
			# SIPp's built-in UAC sends in-dialog requests without Route
			match_dialog();
			\$du = \"sip:127.0.0.1:$UAS_PLAIN\";
		}
		t_relay();
		exit;
	}
	if (is_method(\"OPTIONS\")) {
		if (\$rU == \"reload\") {
			sst_reload();
			xlog(\"L_ERR\", \"SST_RELOADED \$var(sst_reload_count)\n\");
		} else if (\$rU == \"minse\") {
			sst_check(\"100\", \"50\");
			xlog(\"L_ERR\", \"SST_CHECK rc=\$rc min_se=\$var(sst_min_se)\n\");
			sst_update(\"0\", \"50\", \"uac\");
			xlog(\"L_ERR\", \"SST_UPDATE se=\$var(sst_session_expires) min_se=\$var(sst_min_se)\n\");
			sst_check(\"60\", \"50\");
			xlog(\"L_ERR\", \"SST_CHECK60 rc=\$rc\n\");
		} else {
			sst_status();
			sst_stats();
			sst_prometheus();
			xlog(\"L_ERR\", \"SST_STATUS \$var(sst_status)\n\");
			xlog(\"L_ERR\", \"SST_STATS \$var(sst_stats)\n\");
		}
		send_reply(200, \"OK\");
		exit;
	}
	if (\$rU == \"timer\")
		\$du = \"sip:127.0.0.1:$UAS_TIMER\";
	else if (\$rU == \"gw422\")
		\$du = \"sip:127.0.0.1:$UAS_422\";
	else if (\$rU == \"reqtimer\")
		\$du = \"sip:127.0.0.1:$UAS_REQ\";
	else
		\$du = \"sip:127.0.0.1:$UAS_PLAIN\";
	record_route();
	create_dialog();
	t_relay();
}
" || exit 1

sipp -sf "$WORK/uas_timer.xml" -i 127.0.0.1 -p "$UAS_TIMER" -bg > /dev/null 2>&1
sipp -sn uas -i 127.0.0.1 -p "$UAS_PLAIN" -trace_msg -message_file "$WORK/uas_plain.msg" -bg > /dev/null 2>&1
sipp -sf "$WORK/uas_422.xml" -i 127.0.0.1 -p "$UAS_422" -bg > /dev/null 2>&1
sipp -sf "$WORK/uas_req.xml" -i 127.0.0.1 -p "$UAS_REQ" -bg > /dev/null 2>&1
for p in "$UAS_TIMER" "$UAS_PLAIN" "$UAS_422" "$UAS_REQ"; do
	BG_PIDS+=("$(pgrep -n -f "sipp .*-p $p")")
done

# uac <scenario args...>: one call, in the background; UAC=pid
N=0
uac() {
	N=$((N + 1))
	sipp "$@" "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" -m 1 -timeout 30 -timeout_error \
		-trace_err -error_file "$WORK/uac$N.err" > "$WORK/uac$N.log" 2>&1 &
	UAC=$!
}
# wait for the UAC: UAC_RC is SIPp's exit code, 0 when every call succeeded
uac_wait() { wait "$UAC"; UAC_RC=$?; }
cat > "$WORK/options.xml" <<'EOF'
<?xml version="1.0" encoding="ISO-8859-1" ?>
<scenario name="options">
  <send><![CDATA[
OPTIONS sip:[service]@[remote_ip]:[remote_port] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:t@[local_ip]:[local_port]>;tag=[pid]
To: <sip:[service]@[remote_ip]:[remote_port]>
Call-ID: [call_id]
CSeq: 1 OPTIONS
Max-Forwards: 70
Content-Length: 0

]]></send>
  <recv response="200"/>
</scenario>
EOF
# options <user>: an OPTIONS to the proxy, from another port than the UAC's
options() {
	sipp "127.0.0.1:$PORT" -i 127.0.0.1 -p $((UAC_PORT + 1)) -m 1 -s "$1" -timeout 5 \
		-sf "$WORK/options.xml" > /dev/null 2>&1
}
# lifetime <caller>: timeout - start of the caller's dialog (an ended
# dialog can linger in dlg_list for a moment: it is skipped)
lifetime() {
	json_get "$(mi dlg_list)" "[d['timeout'] - d['timestart'] for d in r['result']['Dialogs']
		if d['from_uri'].startswith('sip:$1@') and d['timeout'] > 0]"
}
in_range() { python3 -I -c 'import sys; v=eval(sys.argv[1]); sys.exit(not (len(v)==1 and int(sys.argv[2])<=v[0]<=int(sys.argv[3])))' "$1" "$2" "$3"; }
sst_show() { mi sst_show; }

# 1. no timers at the UAC: the proxy asks, with the account policy (600)
uac -sn uac -d 3000
sleep 1
check "INVITE gets Session-Expires from the policy" grep -q '^Session-Expires: 600' "$WORK/uas_plain.msg"
check "no timers on either side: long dialog lifetime" in_range "$(lifetime sipp)" 43200 43205
uac_wait
check "plain call completes" test "$UAC_RC" = 0

# 2. timers at the UAC only, with a refresh
uac -sf "$WORK/uac_timer.xml" -s timer
sleep 2.5
show=$(sst_show)
check "sst_show: one dialog, interval 1800, uac refreshes" \
	test "$(json_get "$show" '[(d["se_interval"], d["refresher"]) for d in r["result"]["dialogs"]]')" = "[(1800, 'uac')]"
check "sst_show: the re-INVITE counted as a refresh" \
	test "$(json_get "$show" '[d["refreshes"] for d in r["result"]["dialogs"]]')" = "[1]"
check "dialog lifetime is the session interval" in_range "$(lifetime timer)" 1800 1805
options status
sleep 0.5
check "sst_status() in a worker lists the dialog" \
	test "$(json_get "$(grep -a 'SST_STATUS' "$WORK/opensips.log" | tail -1 | sed 's/.*SST_STATUS //')" '[d["interval"] for d in r]')" = "[1800]"
check "sst_stats() reports one active session" \
	test "$(json_get "$(grep -a 'SST_STATS' "$WORK/opensips.log" | tail -1 | sed 's/.*SST_STATS //')" 'r["active"]')" = 1
uac_wait
check "UAC got Session-Expires;refresher=uac and Require: timer in the 200" test "$UAC_RC" = 0
sleep 0.5
check "sst_show empty after hangup" test "$(json_get "$(sst_show)" 'r["result"]["dialogs"]')" = "[]"

# 3. reload the policies
printf 'sipp,900,90,uas\n' > "$WORK/policies.csv"
options reload
sleep 0.3
check "sst_reload() loaded 1 policy" grep -qa 'SST_RELOADED 1' "$WORK/opensips.log"
: > "$WORK/uas_plain.msg"
uac -sn uac -d 500
uac_wait
check "a call after the reload completes" test "$UAC_RC" = 0
check "the next INVITE uses the reloaded policy" grep -q '^Session-Expires: 900' "$WORK/uas_plain.msg"

# 5. Require: timer already in the 2xx: only Session-Expires is added
inserted() { json_get "$(mi get_statistics '[["rust_sst:"]]')" 'r["result"]["rust_sst:headers_inserted"]'; }
before=$(inserted)
uac -sf "$WORK/uac_timer.xml" -s reqtimer
uac_wait
check "a call to a UAS that requires timer completes" test "$UAC_RC" = 0
check "headers_inserted counts the 2 Session-Expires, not Require" test "$(( $(inserted) - before ))" = 2

# 4. a 422 teaches the destination's Min-SE
uac -sn uac -s gw422
uac_wait
: > "$WORK/uas_plain.msg"
uac -sn uac -d 500
uac_wait
check "a call after the 422 completes" test "$UAC_RC" = 0
check "the next INVITE to that host asks for the learned 3600" grep -q '^Session-Expires: 3600' "$WORK/uas_plain.msg"

# 6. an explicit Min-SE below the RFC 4028 floor is raised to 90
options minse
sleep 0.5
check "sst_check(100, 50): accepted, Min-SE 90" grep -qa 'SST_CHECK rc=1 min_se=90$' "$WORK/opensips.log"
check "sst_update(0, 50, ...): Min-SE 90" grep -qa 'SST_UPDATE se=1800;refresher=uac min_se=90$' "$WORK/opensips.log"
check "sst_check(60, 50): 60 is below 90, refused" grep -qa 'SST_CHECK60 rc=-1$' "$WORK/opensips.log"

stats=$(mi get_statistics '[["rust_sst:"]]')
check "statistics: no session left active" test "$(json_get "$stats" 'r["result"]["rust_sst:active"]')" = 0
check "statistics: two refreshes (one per re-INVITE)" test "$(json_get "$stats" 'r["result"]["rust_sst:refreshes"]')" = 2
check "no crash or panic in the log" log_clean
[ "$FAIL" -gt 0 ] && for f in "$WORK"/uac*.err; do echo "== $f"; head -5 "$f"; done
stop_opensips
finish
