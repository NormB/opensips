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
# Needs: make all, the contrib build of rust_concurrent_calls, sipp.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

UAS_PORT=$((PORT + 1))
UAC_PORT=$((PORT + 2))
printf '# account,limit\nsipp,2\n' > "$WORK/limits.csv"

start_opensips "
loadmodule \"rr.so\"
loadmodule \"sipmsgops.so\"
loadmodule \"dialog.so\"
loadmodule \"$(contrib_so rust_concurrent_calls)\"
modparam(\"rust_concurrent_calls\", \"limits_file\", \"$WORK/limits.csv\")
modparam(\"rust_concurrent_calls\", \"default_limit\", 0)

route {
	if (has_totag()) {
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
		if (!check_concurrent(\"\$fU\")) {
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

check "no crash or panic in the log" log_clean
stop_opensips
finish
