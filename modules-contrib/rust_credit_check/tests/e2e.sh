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
#  3. Billing: a call is billed from its answer (credit_answer()), at the
#     rate of its destination; a call let through by on_error=allow is
#     still billed; an unanswered call is forgotten (credit_drop()), not
#     billed; debits go over https trusting tls_ca_file, and a failed
#     debit is counted. A bad tls_ca_file stops the start.
#
# Needs: make all, the contrib build of rust_credit_check, sipp, python3,
# openssl.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

UAS_PORT=$((PORT + 1))
UAC_PORT=$((PORT + 2))
BILL_PORT=$((PORT + 3))
BACKUP_PORT=$((PORT + 4))

cat > "$WORK/billing.py" <<'EOF'
import http.server, json, ssl, sys, urllib.parse
port, log = int(sys.argv[1]), sys.argv[2]
cert, key = (sys.argv[3], sys.argv[4]) if len(sys.argv) > 4 else (None, None)

class H(http.server.BaseHTTPRequestHandler):
    def record(self, entry):
        with open(log, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def do_GET(self):
        q = urllib.parse.urlparse(self.path).query
        account = urllib.parse.parse_qs(q, keep_blank_values=True).get("account", [None])
        self.record({"get": account})
        body = b'{"balance": 100}'
        # accounts named down* find the billing API broken
        self.send_response(500 if (account[0] or "").startswith("down") else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        debit = json.loads(self.rfile.read(n))
        self.record({"post": debit})
        # debits of faildebit* accounts are refused
        self.send_response(500 if debit["account"].startswith("faildebit") else 200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass

s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
if cert:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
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

# calls <account> <n> [ms]: n simultaneous calls of ms (3000), all
# INVITEs before the first BYE (a debit forgets the cached balance);
# prints "ok/failed"
calls() {
	rm -f "$WORK/uac.csv"
	sipp -sn uac "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" -s "$1" \
		-m "$2" -l "$2" -r 20 -d "${3:-3000}" -timeout 30 -timeout_error \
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

# ── 3. billing ───────────────────────────────────────────────────

BILL2_PORT=$((PORT + 5))
TLS_PORT=$((PORT + 6))
RING_PORT=$((PORT + 7))
DEAD_PORT=$((PORT + 8))

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-keyout "$WORK/ca.key" -out "$WORK/ca.pem" -subj "/CN=credit e2e CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$WORK/srv.key" -out "$WORK/srv.csr" -subj "/CN=127.0.0.1" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' > "$WORK/srv.ext"
openssl x509 -req -in "$WORK/srv.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
	-CAcreateserial -days 2 -extfile "$WORK/srv.ext" -out "$WORK/srv.pem" 2>/dev/null
touch "$WORK/bill2.log" "$WORK/tls.log"
python3 -I "$WORK/billing.py" "$BILL2_PORT" "$WORK/bill2.log" & BG_PIDS+=($!)
python3 -I "$WORK/billing.py" "$TLS_PORT" "$WORK/tls.log" "$WORK/srv.pem" "$WORK/srv.key" & BG_PIDS+=($!)
printf '44,6\n' > "$WORK/rates.csv"

# a callee that rings for 2 s before it answers
cat > "$WORK/ring.xml" <<'EOF'
<?xml version="1.0" encoding="ISO-8859-1" ?>
<scenario name="ring then answer">
  <recv request="INVITE"/>
  <send><![CDATA[
SIP/2.0 180 Ringing
[last_Via:]
[last_From:]
[last_To:];tag=[pid]SIPpTag01[call_number]
[last_Call-ID:]
[last_CSeq:]
Contact: <sip:[local_ip]:[local_port];transport=[transport]>
Content-Length: 0

]]></send>
  <pause milliseconds="2000"/>
  <send retrans="500"><![CDATA[
SIP/2.0 200 OK
[last_Via:]
[last_From:]
[last_To:];tag=[pid]SIPpTag01[call_number]
[last_Call-ID:]
[last_CSeq:]
Contact: <sip:[local_ip]:[local_port];transport=[transport]>
Content-Length: 0

]]></send>
  <recv request="ACK"/>
  <recv request="BYE"/>
  <send><![CDATA[
SIP/2.0 200 OK
[last_Via:]
[last_From:]
[last_To:]
[last_Call-ID:]
[last_CSeq:]
Content-Length: 0

]]></send>
</scenario>
EOF
sipp -sf "$WORK/ring.xml" -i 127.0.0.1 -p "$RING_PORT" -bg > /dev/null 2>&1
BG_PIDS+=("$(pgrep -n -f "sipp -sf $WORK/ring.xml")")

MOD3="loadmodule \"sipmsgops.so\"
loadmodule \"$(contrib_so rust_credit_check)\"
modparam(\"tm\", \"fr_timeout\", 2)
modparam(\"rust_credit_check\", \"billing_url\", \"http://127.0.0.1:$BILL2_PORT/balance\")
modparam(\"rust_credit_check\", \"debit_url\", \"https://127.0.0.1:$TLS_PORT/debit\")
modparam(\"rust_credit_check\", \"debit_on_end\", 1)
modparam(\"rust_credit_check\", \"on_error\", \"allow\")
modparam(\"rust_credit_check\", \"rate_file\", \"$WORK/rates.csv\")
modparam(\"rust_credit_check\", \"rate_per_min\", 1)
modparam(\"rust_credit_check\", \"http_timeout\", 1)"
ROUTE3="
route {
	if (has_totag()) {
		if (is_method(\"BYE\"))
			credit_end(\"\$rU\");
		\$du = \"sip:127.0.0.1:$RING_PORT\";
		t_relay();
		exit;
	}
	if (\$rU == \"stats\") {
		credit_stats();
		xlog(\"L_ERR\", \"T STATS \$var(credit_stats)\n\");
		send_reply(200, \"OK\");
		exit;
	}
	if (is_method(\"INVITE\")) {
		if (!credit_check_dest(\"\$rU\", \"\$rU\")) {
			send_reply(402, \"Payment Required\");
			exit;
		}
		t_on_reply(\"answer\");
		t_on_failure(\"unanswered\");
		\$du = \"sip:127.0.0.1:$RING_PORT\";
		if (\$rU =~ \"^dead\")
			\$du = \"sip:127.0.0.1:$DEAD_PORT\";
		t_relay();
		exit;
	}
	send_reply(200, \"OK\");
}
onreply_route[answer] {
	if (t_check_status(\"2[0-9][0-9]\"))
		credit_answer();
}
failure_route[unanswered] {
	credit_drop();
}"

bad_start() { # bad_start <modparam line> <expected log text>
	start_opensips "$MOD3
$1
$ROUTE3" > /dev/null 2>&1
	local rc=$?
	stop_opensips
	[ $rc -ne 0 ] && grep -q "$2" "$WORK/opensips.log"
}
check "unreadable tls_ca_file stops the start" bad_start \
	"modparam(\"rust_credit_check\", \"tls_ca_file\", \"$WORK/none.pem\")" "tls_ca_file"
printf 'not a certificate\n' > "$WORK/bad.pem"
check "tls_ca_file without a certificate stops the start" bad_start \
	"modparam(\"rust_credit_check\", \"tls_ca_file\", \"$WORK/bad.pem\")" "tls_ca_file"

start_opensips "$MOD3
modparam(\"rust_credit_check\", \"tls_ca_file\", \"$WORK/ca.pem\")
$ROUTE3" || exit 1

# debit <account>: the debit posted for it, as JSON ("" if none)
debit() { grep '"post"' "$WORK/tls.log" | python3 -I -c '
import json, sys
for e in map(json.loads, sys.stdin):
    if e["post"]["account"] == sys.argv[1]:
        print(json.dumps(e["post"]))' "$1"; }
field() { json_get "$1" "r['$2']"; }

check "a call that rings 2 s connects" test "$(calls 44777 1 1000)" = "1/0"
sleep 1
d=$(debit 44777)
check "debit sent over https, trusting tls_ca_file" test -n "$d"
check "billed from the answer, not the INVITE (1 s, not 3 s)" \
	test "$(field "$d" duration_secs)" -ge 1 -a "$(field "$d" duration_secs)" -le 2
check "costed at the rate of the destination (44: 6/min)" \
	python3 -I -c 'import sys; d, c = int(sys.argv[1]), float(sys.argv[2]); sys.exit(abs(c - round(d * 6 / 60, 2)) > 1e-9)' \
	"$(field "$d" duration_secs)" "$(field "$d" cost)"

check "billing API down, on_error=allow: the call connects" test "$(calls down5 1 1000)" = "1/0"
sleep 1
check "... and is still billed" test -n "$(debit down5)"

calls dead1 1 1000 > /dev/null  # 408 after fr_timeout (2 s)
sleep 1
check "an unanswered call is not billed" test -z "$(debit dead1)"
sip_req OPTIONS stats > /dev/null
check "... and its timing is dropped" \
	test "$(grep -a 'T STATS' "$WORK/opensips.log" | tail -1 | sed 's/.*T STATS //' | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["timed_calls"])')" = 0

calls faildebit1 1 1000 > /dev/null
sleep 2
check "a refused debit is counted in debits_failed" test "$(stat_of debits_failed)" = 1

check "no crash or panic in the log" log_clean
stop_opensips
finish
