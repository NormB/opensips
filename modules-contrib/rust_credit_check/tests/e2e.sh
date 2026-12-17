#!/bin/bash
#
# rust_credit_check with real calls across several workers, against a
# billing API and a backup (small Python servers logging every request).
#
#  1. 8 calls for one account: the balance is fetched once (the cache is
#     shared by the workers), every call is debited on BYE, whichever
#     worker handles the BYE, and the account reaches the billing API
#     intact even when it holds URL metacharacters.
#  2. The primary goes down: the next fetch fails over to the backup and
#     calls still connect.
#
# Needs: make all, the contrib build of rust_credit_check, sipp, python3.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

UAS_PORT=$((PORT + 1))
UAC_PORT=$((PORT + 2))
BILL_PORT=$((PORT + 3))
BACKUP_PORT=$((PORT + 4))

cat > "$WORK/billing.py" <<'EOF'
import http.server, json, sys, urllib.parse
port, log = int(sys.argv[1]), sys.argv[2]

class H(http.server.BaseHTTPRequestHandler):
    def record(self, entry):
        with open(log, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def do_GET(self):
        q = urllib.parse.urlparse(self.path).query
        self.record({"get": urllib.parse.parse_qs(q, keep_blank_values=True).get("account", [None])})
        body = b'{"balance": 100}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.record({"post": json.loads(self.rfile.read(n))})
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
EOF
python3 -I "$WORK/billing.py" "$BILL_PORT" "$WORK/billing.log" & BILL_PID=$!
python3 -I "$WORK/billing.py" "$BACKUP_PORT" "$WORK/backup.log" & BG_PIDS+=($!)
BG_PIDS+=("$BILL_PID")
touch "$WORK/billing.log" "$WORK/backup.log"

start_opensips "
loadmodule \"sipmsgops.so\"
loadmodule \"$(contrib_so rust_credit_check)\"
modparam(\"rust_credit_check\", \"billing_url\", \"http://127.0.0.1:$BILL_PORT/balance\")
modparam(\"rust_credit_check\", \"billing_url_backup\", \"http://127.0.0.1:$BACKUP_PORT/balance\")
modparam(\"rust_credit_check\", \"debit_url\", \"http://127.0.0.1:$BILL_PORT/debit\")
modparam(\"rust_credit_check\", \"debit_on_end\", 1)
modparam(\"rust_credit_check\", \"cache_ttl\", 300)
modparam(\"rust_credit_check\", \"http_timeout\", 1)

route {
	if (has_totag()) {
		if (is_method(\"BYE\"))
			credit_end(\"\$rU\");
		\$du = \"sip:127.0.0.1:$UAS_PORT\";
		t_relay();
		exit;
	}
	if (is_method(\"INVITE\")) {
		if (!credit_check(\"\$rU\")) {
			send_reply(402, \"Payment Required\");
			exit;
		}
		\$du = \"sip:127.0.0.1:$UAS_PORT\";
		t_relay();
		exit;
	}
	send_reply(200, \"OK\");
}
" || exit 1

sipp -sn uas -i 127.0.0.1 -p "$UAS_PORT" -bg > /dev/null 2>&1
BG_PIDS+=("$(pgrep -n -f "sipp -sn uas -i 127.0.0.1 -p $UAS_PORT")")

# calls <account> <n>: n simultaneous 3 s calls, all INVITEs before the
# first BYE (a debit forgets the cached balance); prints "ok/failed"
calls() {
	rm -f "$WORK/uac.csv"
	sipp -sn uac "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" -s "$1" \
		-m "$2" -l "$2" -r 20 -d 3000 -timeout 30 -timeout_error \
		-trace_stat -stf "$WORK/uac.csv" > /dev/null 2>&1
	tail -1 "$WORK/uac.csv" | awk -F';' '{print $16 "/" $18}'
}
count() { grep -c "$1" "$2"; }
stat_of() {
	json_get "$(mi get_statistics '[["rust_credit_check:"]]')" "r['result'].get('rust_credit_check:$1')"
}

ACCOUNT='x&admin=1'
check "8 calls connect" test "$(calls "$ACCOUNT" 8)" = "8/0"
sleep 1
check "balance fetched once for 8 calls (shared cache)" test "$(count '"get"' "$WORK/billing.log")" = 1
check "account reaches the billing API intact" \
	test "$(json_get "$(grep '"get"' "$WORK/billing.log" | head -1)" 'r["get"][0]')" = "$ACCOUNT"
check "every call debited on BYE" test "$(count '"post"' "$WORK/billing.log")" = 8
check "debits name the account and the duration" \
	test "$(grep '"post"' "$WORK/billing.log" | python3 -I -c '
import json, sys
ok = all(e["post"]["account"] == sys.argv[1] and 3 <= e["post"]["duration_secs"] <= 5
         for e in map(json.loads, sys.stdin))
print(ok)' "$ACCOUNT")" = True
check "stats are module-wide: 7 cache hits, 1 miss" test "$(stat_of cache_hits)/$(stat_of cache_misses)" = "7/1"
check "stats: 8 debits sent" test "$(stat_of debits_sent)" = 8

# the primary goes away: a new account fails over to the backup
kill "$BILL_PID"; wait "$BILL_PID" 2>/dev/null
check "with the primary down, calls still connect" test "$(calls fresh 2)" = "2/0"
check "the backup served the balance" test "$(count '"get"' "$WORK/backup.log")" = 1
check "one failover counted" test "$(stat_of failovers)" = 1

check "no crash or panic in the log" log_clean
stop_opensips
finish
