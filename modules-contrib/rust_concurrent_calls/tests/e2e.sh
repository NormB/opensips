#!/bin/bash
#
# rust_concurrent_calls with real calls across several workers.
#
# A SIPp UAC places 3 simultaneous calls for one account with a limit of
# 2 through OpenSIPS to a SIPp UAS. In auto mode check_concurrent() must
# admit 2 and reject 1 (486), the MI process must see the live count
# (shared memory, not per worker), and once the calls hang up every
# count must be back to zero so the limit can be used again.
#
# Then (accounts named by the To user): calls up at a concurrent_reset
# must not free the slots of calls taken after it; concurrent_dec() on
# the BYE of an automatically tracked call must not release it a second
# time; the manual functions count a direction; with publish_events a
# call refused during a cooldown is logged.
#
# Needs: make all, the contrib build of rust_concurrent_calls, sipp.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

UAS_PORT=$((PORT + 1))
UAC_PORT=$((PORT + 2))
UAC2_PORT=$((PORT + 3))
printf '# account,limit\nsipp,2\nreset2,2\ndec2,2\n' > "$WORK/limits.csv"

start_opensips "
loadmodule \"rr.so\"
loadmodule \"sipmsgops.so\"
loadmodule \"dialog.so\"
loadmodule \"$(contrib_so rust_concurrent_calls)\"
modparam(\"rust_concurrent_calls\", \"limits_file\", \"$WORK/limits.csv\")
modparam(\"rust_concurrent_calls\", \"default_limit\", 0)

route {
	\$var(acct) = \$fU;
	if (\$tU != \"service\")
		\$var(acct) = \$tU;
	if (is_method(\"OPTIONS\")) {
		if (\$rU == \"acqin\") concurrent_acquire(\"manual1\", \"inbound\");
		else if (\$rU == \"acqout\") concurrent_acquire(\"manual1\", \"out\");
		else if (\$rU == \"acqbad\") concurrent_acquire(\"manual1\", \"sideways\");
		else if (\$rU == \"incin\") concurrent_inc(\"manual1\", \"inbound\");
		else if (\$rU == \"decin\") concurrent_dec(\"manual1\", \"inbound\");
		else if (\$rU == \"decout\") concurrent_dec(\"manual1\", \"outbound\");
		send_reply(200, \"rc \$rc\");
		exit;
	}
	if (has_totag()) {
		if (is_method(\"BYE\") && \$var(acct) == \"dec2\")
			concurrent_dec(\"\$var(acct)\");
		# SIPp's built-in UAC sends ACK/BYE to the proxy without a
		# Route: find the dialog and relay to the UAS
		if (!loose_route()) {
			match_dialog();
			\$du = \"sip:127.0.0.1:$UAS_PORT\";
		}
		t_relay();
		exit;
	}
	if (is_method(\"INVITE\")) {
		if (!check_concurrent(\"\$var(acct)\")) {
			send_reply(486, \"Busy Here\");
			exit;
		}
		record_route();
		\$du = \"sip:127.0.0.1:$UAS_PORT\";
		t_relay();
		exit;
	}
	send_reply(200, \"OK\");
}
" || exit 1

sipp -sn uas -i 127.0.0.1 -p "$UAS_PORT" -bg > /dev/null 2>&1
UAS_PID=$(pgrep -n -f "sipp -sn uas -i 127.0.0.1 -p $UAS_PORT")
BG_PIDS+=("$UAS_PID")

# 3 calls at once, 4 s each
run_calls() {
	sipp -sn uac "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" \
		-m 3 -l 3 -r 50 -d 4000 -timeout 20 -timeout_error \
		-trace_stat -stf "$WORK/uac.csv" > /dev/null 2>&1 &
	UAC=$!
}

run_calls
sleep 2
show=$(mi concurrent_show)
check "MI process sees 2 live calls" \
	test "$(json_get "$show" '[a["count"] for a in r["result"]["accounts"] if a["account"]=="sipp"]')" = "[2]"
check "MI shows the file limit" \
	test "$(json_get "$show" '[a["limit"] for a in r["result"]["accounts"]]')" = "[2]"
wait $UAC
stats=$(mi get_statistics '[["rust_concurrent_calls:"]]')
check "2 calls allowed" test "$(json_get "$stats" 'r["result"]["rust_concurrent_calls:concurrent_allowed"]')" = 2
check "1 call blocked" test "$(json_get "$stats" 'r["result"]["rust_concurrent_calls:concurrent_blocked"]')" = 1
check "UAC saw 2 successes and 1 failure" \
	test "$(tail -1 "$WORK/uac.csv" | awk -F';' '{print $16 "/" $18}')" = "2/1"

sleep 1
show=$(mi concurrent_show)
check "all calls released after hangup" test "$(json_get "$show" 'r["result"]["accounts"]')" = "[]"
stats=$(mi get_statistics '[["rust_concurrent_calls:"]]')
check "active gauge back to 0" \
	test "$(json_get "$stats" 'r["result"]["rust_concurrent_calls:concurrent_active"]')" = 0

# the released slots can be used again
rm -f "$WORK/uac.csv"
run_calls
wait $UAC
check "second round: 2 successes, 1 failure again" \
	test "$(tail -1 "$WORK/uac.csv" | awk -F';' '{print $16 "/" $18}')" = "2/1"

# an MI override from the MI process applies in the SIP workers
mi concurrent_override '{"account":"sipp","limit":"3"}' > /dev/null
rm -f "$WORK/uac.csv"
run_calls
wait $UAC
check "override 3 admits all 3 calls" \
	test "$(tail -1 "$WORK/uac.csv" | awk -F';' '{print $16 "/" $18}')" = "3/0"

# calls <account> <ms> <port>: one call in the background
call() {
	sipp -sn uac "127.0.0.1:$PORT" -i 127.0.0.1 -p "$3" -s "$1" \
		-m 1 -d "$2" -timeout 20 -timeout_error \
		-trace_stat -stf "$WORK/uac-$3.csv" > /dev/null 2>&1 &
}
count_of() {
	json_get "$(mi concurrent_show)" "[a['$2'] for a in r['result']['accounts'] if a['account']=='$1'] or [0]"
}
result_of() { tail -1 "$WORK/uac-$1.csv" | awk -F';' '{print $16 "/" $18}'; }

# calls up at a reset: their end must not free the new calls' slots
sipp -sn uac "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" -s reset2 \
	-m 2 -l 2 -r 50 -d 3000 -timeout 20 -timeout_error > /dev/null 2>&1 & OLD=$!
sleep 1
mi concurrent_reset > /dev/null
check "after the reset the account counts 0" test "$(count_of reset2 count)" = "[0]"
sipp -sn uac "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC2_PORT" -s reset2 \
	-m 2 -l 2 -r 50 -d 6000 -timeout 20 -timeout_error > /dev/null 2>&1 & NEW=$!
wait $OLD
sleep 1
check "the calls from before the reset ended: the 2 new ones still count" \
	test "$(count_of reset2 count)" = "[2]"
rm -f "$WORK/uac-$((PORT + 4)).csv"
call reset2 1000 $((PORT + 4)); wait $!
check "... so the limit of 2 still holds" test "$(result_of $((PORT + 4)))" = "0/1"
wait $NEW

# concurrent_dec() on the BYE of a tracked call, then its dialog ends
call dec2 6000 "$UAC2_PORT"; LONG=$!
sleep 0.5
call dec2 1000 "$UAC_PORT"; wait $!
sleep 1
check "concurrent_dec() and the dialog end release the call once" \
	test "$(count_of dec2 count)" = "[1]"
wait $LONG
sleep 1
check "... and the other call when it ends" test "$(count_of dec2 count)" = "[0]"

# manual functions with a direction
mi concurrent_override '{"account":"manual1","limit":"5"}' > /dev/null
check "concurrent_acquire(account, \"inbound\")" test "$(sip_req OPTIONS acqin)" = "200 rc 1"
check "concurrent_acquire(account, \"out\")" test "$(sip_req OPTIONS acqout)" = "200 rc 1"
check "concurrent_inc(account, \"inbound\")" test "$(sip_req OPTIONS incin)" = "200 rc 1"
check "inbound counts 2, outbound 1, total 3" \
	test "$(count_of manual1 inbound)/$(count_of manual1 outbound)/$(count_of manual1 count)" = "[2]/[1]/[3]"
check "a bad direction is an error (-2)" test "$(sip_req OPTIONS acqbad)" = "200 rc -2"
sip_req OPTIONS decin > /dev/null
check "concurrent_dec(account, \"inbound\") releases inbound" \
	test "$(count_of manual1 inbound)/$(count_of manual1 count)" = "[1]/[2]"

check "no crash or panic in the log" log_clean
stop_opensips

# with publish_events, a call refused during a cooldown is logged
start_opensips "
loadmodule \"$(contrib_so rust_concurrent_calls)\"
modparam(\"rust_concurrent_calls\", \"limits_file\", \"$WORK/limits.csv\")
modparam(\"rust_concurrent_calls\", \"default_limit\", 0)
modparam(\"rust_concurrent_calls\", \"cooldown_secs\", 30)
modparam(\"rust_concurrent_calls\", \"publish_events\", 1)
modparam(\"rust_concurrent_calls\", \"auto_track\", 0)
route {
	concurrent_acquire(\"cool\");
	send_reply(200, \"rc \$rc\");
}" || exit 1
sip_req OPTIONS x > /dev/null
sip_req OPTIONS x > /dev/null
sleep 0.5
check "the limit block is logged" grep -aq 'BLOCKED account=cool dir=Total count=0 limit=0' "$WORK/opensips.log"
check "the cooldown block is logged" grep -aq 'BLOCKED account=cool dir=Total cooldown' "$WORK/opensips.log"
check "no crash or panic in the log" log_clean
stop_opensips
finish
