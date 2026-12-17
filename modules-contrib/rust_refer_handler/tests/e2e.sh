#!/bin/bash
#
# rust_refer_handler through a 4-worker OpenSIPS, driven by SIPp.
#
#  1. Script functions on single requests: handle_refer() with
#     allowed_targets, handle_notify() fed the sipfrag body, refer_status(),
#     check_transfer_target(), send_refer_notify(), handle_attended_refer(),
#     refer_stats(), refer_prometheus(). Every request can land on another
#     worker: the state is shared.
#  2. transfer_timeout_secs + reconnect_on_failure: an unanswered transfer
#     fails and asks for a reconnect.
#  3. auto_process: a REFER and its NOTIFYs inside a dialog are tracked
#     with no script call, Replaces taken from the Refer-To.
#  4. MI refer_show / refer_clear, statistics, publish_events.
#
# Needs: make all, the contrib build of rust_refer_handler, sipp.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

UAS_PORT=$((PORT + 1))
UAC_PORT=$((PORT + 2))

start_opensips "
loadmodule \"rr.so\"
loadmodule \"sipmsgops.so\"
loadmodule \"dialog.so\"
loadmodule \"$(contrib_so rust_refer_handler)\"
modparam(\"rust_refer_handler\", \"allowed_targets\", \"sip:*@example.com, sip:+1???@pbx.example.net\")
modparam(\"rust_refer_handler\", \"auto_process\", 1)
modparam(\"rust_refer_handler\", \"transfer_timeout_secs\", 2)
modparam(\"rust_refer_handler\", \"reconnect_on_failure\", 1)
modparam(\"rust_refer_handler\", \"publish_events\", 1)

route {
	if (has_totag()) {
		loose_route();
		t_relay();
		exit;
	}
	if (is_method(\"INVITE\")) {
		record_route();
		create_dialog();
		\$du = \"sip:127.0.0.1:$UAS_PORT\";
		t_relay();
		exit;
	}
	if (is_method(\"REFER\")) {
		if (\$rU == \"attended\") {
			handle_attended_refer(\$hdr(Refer-To), \$hdr(X-Replaces));
			xlog(\"L_ERR\", \"T REFER \$ci rc=\$rc replaces=\$var(refer_replaces) call=\$var(refer_replaces_callid)\n\");
		} else {
			handle_refer(\$hdr(Refer-To));
			xlog(\"L_ERR\", \"T REFER \$ci rc=\$rc\n\");
		}
		send_reply(202, \"Accepted\");
		exit;
	}
	if (is_method(\"NOTIFY\")) {
		handle_notify(\$ci, \$rb);
		xlog(\"L_ERR\", \"T NOTIFY \$ci rc=\$rc\n\");
		send_reply(200, \"OK\");
		exit;
	}
	# OPTIONS: queries, the subject in X-Arg
	if (\$rU == \"status\") {
		refer_status(\$hdr(X-Arg));
		xlog(\"L_ERR\", \"T STATUS \$hdr(X-Arg) rc=\$rc status=\$var(refer_status) to=\$var(refer_to) reconnect=\$var(refer_reconnect)\n\");
	} else if (\$rU == \"target\") {
		check_transfer_target(\$hdr(X-Arg));
		xlog(\"L_ERR\", \"T TARGET \$hdr(X-Arg) rc=\$rc\n\");
	} else if (\$rU == \"notify\") {
		send_refer_notify(\$hdr(X-Arg), \"180\");
		xlog(\"L_ERR\", \"T SEND rc=\$rc cseq=\$var(refer_notify_cseq) body=\$var(refer_notify_body) state=\$var(refer_notify_state)\n\");
	} else if (\$rU == \"stats\") {
		refer_stats();
		refer_prometheus();
		xlog(\"L_ERR\", \"T STATS \$var(refer_stats)\n\");
		xlog(\"L_ERR\", \"T PROM \$var(refer_prom)\n\");
	}
	send_reply(200, \"OK\");
}
" || exit 1

# req <method> <user> <call-id> [header lines] [-- sipfrag body]: one
# out-of-dialog request, waiting for its reply
N=0
req() {
	local method=$1 user=$2 cid=$3 hdrs='' body='' ctype=''
	shift 3
	while [ $# -gt 0 ]; do
		if [ "$1" = -- ]; then body=$2; ctype='Content-Type: message/sipfrag
'; break; fi
		hdrs="$hdrs$1
"
		shift
	done
	N=$((N + 1))
	cat > "$WORK/req$N.xml" <<EOF
<?xml version="1.0" encoding="ISO-8859-1" ?>
<scenario name="one request">
  <send><![CDATA[
$method sip:$user@[remote_ip]:[remote_port] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:alice@[local_ip]:[local_port]>;tag=[pid]
To: <sip:$user@[remote_ip]:[remote_port]>
Call-ID: [call_id]
CSeq: $N $method
Max-Forwards: 70
Contact: <sip:alice@[local_ip]:[local_port]>
$hdrs${ctype}Content-Length: [len]

$body
]]></send>
  <recv response="200" optional="true" next="ok"/>
  <recv response="202"/>
  <label id="ok"/>
</scenario>
EOF
	sipp "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" -m 1 -timeout 5 -timeout_error \
		-sf "$WORK/req$N.xml" -cid_str "$cid" -trace_msg -message_file "$WORK/req$N.msg" > "$WORK/req$N.log" 2>&1
}
# logged <pattern>: the module's answer, as the script logged it
logged() { grep -aqE "$1" "$WORK/opensips.log"; }
show() { mi refer_show; }

# 1. blind transfer, allowed target, NOTIFYs with sipfrag bodies
req REFER bob blind-1 'Refer-To: <sip:carol@example.com;transport=udp>'
check "handle_refer() tracks an allowed target" logged 'T REFER blind-1 rc=1$'
req REFER bob blind-2 'Refer-To: <sip:mallory@evil.example.org>'
check "handle_refer() refuses a target outside allowed_targets" logged 'T REFER blind-2 rc=-1$'
check "refer_show lists the transfer, pending" \
	test "$(json_get "$(show)" '[(t["call_id"], t["status"]) for t in r["result"]["transfers"]]')" = "[('blind-1', 'pending')]"
req NOTIFY bob blind-1 'Event: refer' -- 'SIP/2.0 100 Trying'
check "handle_notify() takes a 100 sipfrag" logged 'T NOTIFY blind-1 rc=1$'
req OPTIONS status q1 'X-Arg: blind-1'
check "refer_status(): trying" logged 'T STATUS blind-1 rc=1 status=trying to=<sip:carol@example.com;transport=udp> reconnect=0$'
req NOTIFY bob blind-1 'Event: refer' -- 'SIP/2.0 200 OK'
req NOTIFY bob blind-1 'Event: refer' -- 'SIP/2.0 503 Service Unavailable'
req OPTIONS status q2 'X-Arg: blind-1'
check "a 200 sipfrag completes it, and it stays complete" logged 'T STATUS blind-1 rc=1 status=success '
req NOTIFY bob nobody 'Event: refer' -- 'SIP/2.0 200 OK'
check "handle_notify() for an unknown transfer: -1" logged 'T NOTIFY nobody rc=-1$'
req OPTIONS status q3 'X-Arg: nobody'
check "refer_status() for an unknown transfer: -1, unknown" logged 'T STATUS nobody rc=-1 status=unknown '

# check_transfer_target(): globs, case, URI parameters
req OPTIONS target q4 'X-Arg: <sip:+1555@PBX.example.net;user=phone>'
check "check_transfer_target(): allowed" logged 'T TARGET <sip:\+1555@PBX.example.net;user=phone> rc=1$'
req OPTIONS target q5 'X-Arg: <sip:carol@example.com.evil.example.org>'
check "check_transfer_target(): a look-alike host is refused" logged 'T TARGET <sip:carol@example.com.evil.example.org> rc=-1$'

# send_refer_notify(): CSeq per transfer
req OPTIONS notify q6 'X-Arg: blind-1'
req OPTIONS notify q7 'X-Arg: blind-1'
check "send_refer_notify(): first NOTIFY" logged 'T SEND rc=1 cseq=1 body=SIP/2.0 180 Ringing state=active$'
check "send_refer_notify(): CSeq increments" logged 'T SEND rc=1 cseq=2 body=SIP/2.0 180 Ringing state=active$'

# attended transfer
req REFER attended att-1 'Refer-To: <sip:dave@example.com>' 'X-Replaces: cons-1@h;to-tag=a;from-tag=b'
check "handle_attended_refer(): parsed Replaces" logged 'T REFER att-1 rc=1 replaces=cons-1@h;to-tag=a;from-tag=b call=cons-1@h$'
req REFER attended att-2 'Refer-To: <sip:dave@example.com>' 'X-Replaces: cons-2@h;to-tag=a'
check "handle_attended_refer(): malformed Replaces, -1" logged 'T REFER att-2 rc=-1 '

# 2. no final NOTIFY within transfer_timeout_secs
sleep 2.2
req OPTIONS status q8 'X-Arg: att-1'
check "timed-out transfer fails and asks for a reconnect" logged 'T STATUS att-1 rc=1 status=failed .* reconnect=1$'

# 3. auto_process: REFER and NOTIFYs inside a dialog
dlg_hdrs='Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:alice@[local_ip]:[local_port]>;tag=[pid]SIPpTag00[call_number]
[last_To:]
[routes]
Call-ID: [call_id]
Max-Forwards: 70'
in_dialog() { # in_dialog <method> <cseq> [header lines and body]
	local retrans=' retrans="500"'
	[ "$1" = ACK ] && retrans=''
	cat <<EOF
  <send$retrans><![CDATA[
$1 [next_url] SIP/2.0
$dlg_hdrs
CSeq: $2 $1
Contact: <sip:alice@[local_ip]:[local_port]>
$3
]]></send>
EOF
}
{
	cat <<'EOF'
<?xml version="1.0" encoding="ISO-8859-1" ?>
<scenario name="call with an in-dialog transfer">
  <send retrans="500"><![CDATA[
INVITE sip:bob@[remote_ip]:[remote_port] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:alice@[local_ip]:[local_port]>;tag=[pid]SIPpTag00[call_number]
To: <sip:bob@[remote_ip]:[remote_port]>
Call-ID: [call_id]
CSeq: 1 INVITE
Contact: <sip:alice@[local_ip]:[local_port]>
Max-Forwards: 70
Content-Length: 0

]]></send>
  <recv response="100" optional="true"/>
  <recv response="200" rrs="true"/>
EOF
	in_dialog ACK 1 'Content-Length: 0
'
	in_dialog REFER 2 'Refer-To: <sip:erin@example.com?Replaces=cons-9%40h%3Bto-tag%3Dx%3Bfrom-tag%3Dy>
Content-Length: 0
'
	echo '  <recv response="202"/>'
	in_dialog NOTIFY 3 'Event: refer
Subscription-State: active
Content-Type: message/sipfrag
Content-Length: [len]

SIP/2.0 100 Trying'
	echo '  <recv response="200"/>'
	in_dialog NOTIFY 4 'Event: refer;id=2
Subscription-State: terminated;reason=noresource
Content-Type: message/sipfrag
Content-Length: [len]

SIP/2.0 200 OK'
	echo '  <recv response="200"/>'
	in_dialog BYE 5 'Content-Length: 0
'
	echo '  <recv response="200"/>'
	echo '</scenario>'
} > "$WORK/uac_transfer.xml"

reply() { # reply <code> <reason>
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
Content-Length: 0

]]></send>
EOF
}
{
	echo '<?xml version="1.0" encoding="ISO-8859-1" ?>'
	echo '<scenario name="transferee">'
	echo '  <recv request="INVITE" crlf="true"/>'
	reply 200 OK
	echo '  <recv request="ACK"/>'
	echo '  <recv request="REFER"/>'
	reply 202 Accepted
	echo '  <recv request="NOTIFY"/>'
	reply 200 OK
	echo '  <recv request="NOTIFY"/>'
	reply 200 OK
	echo '  <recv request="BYE"/>'
	reply 200 OK
	echo '</scenario>'
} > "$WORK/uas_transfer.xml"

sipp -sf "$WORK/uas_transfer.xml" -i 127.0.0.1 -p "$UAS_PORT" -m 1 -bg > /dev/null 2>&1
BG_PIDS+=("$(pgrep -n -f "sipp .*-p $UAS_PORT")")
sipp "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" -m 1 -timeout 15 -timeout_error \
	-sf "$WORK/uac_transfer.xml" -cid_str 'auto-%u' -trace_err -error_file "$WORK/uac_transfer.err" \
	> "$WORK/uac_transfer.log" 2>&1
check "the transfer call completes" test $? = 0
auto=$(show)
check "auto_process: the in-dialog transfer was tracked to success" \
	test "$(json_get "$auto" '[(t["status"], t["notify_count"]) for t in r["result"]["transfers"] if t["call_id"].startswith("auto-")]')" = "[('success', 2)]"
check "auto_process: Replaces taken from the Refer-To" \
	test "$(json_get "$auto" '[t["replaces"] for t in r["result"]["transfers"] if t["call_id"].startswith("auto-")]')" = "['cons-9@h;to-tag=x;from-tag=y']"

# 4. statistics, events, MI clear
req REFER bob late-1 'Refer-To: <sip:frank@example.com>'
req OPTIONS stats q9
stats_json=$(grep -a 'T STATS' "$WORK/opensips.log" | tail -1 | sed 's/.*T STATS //')
check "refer_stats(): every worker's transfers" \
	test "$(json_get "$stats_json" '(r["handled"], r["succeeded"], r["failed"], r["timed_out"], r["blocked"])')" = "(5, 2, 2, 2, 1)"
check "refer_prometheus()" logged '^opensips_refer_handled 5$'
s=$(mi get_statistics '[["rust_refer_handler:"]]')
check "statistics: pending gauge" test "$(json_get "$s" 'r["result"]["rust_refer_handler:pending"]')" = 1
check "statistics: unknown NOTIFY counted" test "$(json_get "$s" 'r["result"]["rust_refer_handler:unknown_notify"]')" = 1
check "publish_events: lifecycle events logged" logged 'EVENT E_REFER_STATUS .*"status":"success"'
mi refer_clear > /dev/null
check "refer_clear empties the table" test "$(json_get "$(show)" 'len(r["result"]["transfers"])')" = 0
s=$(mi get_statistics '[["rust_refer_handler:"]]')
check "refer_clear: nothing pending" test "$(json_get "$s" 'r["result"]["rust_refer_handler:pending"]')" = 0
check "no crash or panic in the log" log_clean
stop_opensips

# a full table is not a refusal: -3, not -1, and not counted as blocked
start_opensips "
loadmodule \"sipmsgops.so\"
loadmodule \"$(contrib_so rust_refer_handler)\"
modparam(\"rust_refer_handler\", \"max_pending\", 1)
modparam(\"rust_refer_handler\", \"expire_secs\", 3600)
route {
	if (is_method(\"REFER\")) {
		if (\$rU == \"attended\")
			handle_attended_refer(\$hdr(Refer-To), \$hdr(X-Replaces));
		else
			handle_refer(\$hdr(Refer-To));
		xlog(\"L_ERR\", \"T REFER \$ci rc=\$rc\n\");
		send_reply(202, \"Accepted\");
		exit;
	}
	send_reply(200, \"OK\");
}" || exit 1
req REFER bob full-1 'Refer-To: <sip:carol@example.com>'
check "max_pending 1: the first transfer is tracked" logged 'T REFER full-1 rc=1$'
req REFER bob full-2 'Refer-To: <sip:dave@example.com>'
check "the table is full: handle_refer() returns -3" logged 'T REFER full-2 rc=-3$'
req REFER attended full-3 'Refer-To: <sip:erin@example.com>' 'X-Replaces: c@h;to-tag=a;from-tag=b'
check "... and handle_attended_refer() too" logged 'T REFER full-3 rc=-3$'
s=$(mi get_statistics '[["rust_refer_handler:"]]')
check "a full table is not counted as blocked" test "$(json_get "$s" 'r["result"]["rust_refer_handler:blocked"]')" = 0
check "no crash or panic in the log" log_clean
[ "$FAIL" -gt 0 ] && for f in "$WORK"/*.err; do [ -s "$f" ] && { echo "== $f"; head -20 "$f"; }; done
stop_opensips
finish
