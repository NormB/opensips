#!/bin/bash
#
# rust_http_webhook through OpenSIPS, against a local HTTP(S) receiver
# whose answer depends on the path: /ok 200, /fail 500, /missing 404,
# /slow 200 after 3 s.
#
#  1. Delivery: payload, content type and custom headers arrive; the
#     method_filter skips the rest; the counters (MI, native statistics,
#     webhook_stats(), webhook_prometheus()) are the same from every
#     worker.
#  2. Failures: fan-out to /fail and /missing with retries; 5xx is
#     retried until exhausted, 404 is not; log_errors reports both.
#  3. The bound: max_queue counts payloads in flight, a slow endpoint
#     makes webhook() drop, http_timeout ends the wait, the room comes
#     back.
#  4. Batching: batch_size payloads go out as one JSON array; the rest
#     after batch_timeout_ms.
#  5. TLS: tls_ca_file is trusted; without it the same endpoint fails.
#  6. Bad parameters (url, headers, tls_ca_file) stop the start.
#
# Needs: make all, the contrib build of rust_http_webhook, openssl.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

HTTP_PORT=$((PORT + 1))
HTTPS_PORT=$((PORT + 2))
RECV="$WORK/received.jsonl"

# ── receiver ─────────────────────────────────────────────────────

cat > "$WORK/recv.py" <<'PY'
import http.server, json, ssl, sys, time, threading
port, log, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
lock = threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace")
        with lock, open(log, "a") as f:
            f.write(json.dumps({"path": self.path, "body": body,
                "tls": cert != "-",
                "headers": {k.lower(): v for k, v in self.headers.items()}}) + "\n")
        code = {"/ok": 200, "/fail": 500, "/missing": 404}.get(self.path, 200)
        if self.path == "/slow":
            time.sleep(3)
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *a):
        pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
if cert != "-":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY

# a CA and a server certificate for 127.0.0.1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-keyout "$WORK/ca.key" -out "$WORK/ca.pem" -subj "/CN=webhook e2e CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$WORK/srv.key" -out "$WORK/srv.csr" -subj "/CN=127.0.0.1" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' > "$WORK/srv.ext"
openssl x509 -req -in "$WORK/srv.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
	-CAcreateserial -days 2 -extfile "$WORK/srv.ext" -out "$WORK/srv.pem" 2>/dev/null

python3 -I "$WORK/recv.py" "$HTTP_PORT" "$RECV" - - & BG_PIDS+=($!)
python3 -I "$WORK/recv.py" "$HTTPS_PORT" "$RECV" "$WORK/srv.pem" "$WORK/srv.key" & BG_PIDS+=($!)
sleep 0.5

# ── helpers ──────────────────────────────────────────────────────

# sip <method> <user> [count]: fire requests at OpenSIPS, no wait
sip() {
	python3 -I - "$PORT" "$1" "$2" "${3:-1}" <<'PY'
import socket, sys, uuid
port, method, user, n = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
lp = s.getsockname()[1]
for i in range(n):
    ci = uuid.uuid4().hex
    m = (f"{method} sip:{user}@127.0.0.1:{port} SIP/2.0\r\n"
         f"Via: SIP/2.0/UDP 127.0.0.1:{lp};branch=z9hG4bK{ci}\r\n"
         f"From: <sip:e2e@127.0.0.1>;tag={ci[:8]}\r\nTo: <sip:{user}@127.0.0.1>\r\n"
         f"Call-ID: {ci}\r\nCSeq: 1 {method}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n")
    s.sendto(m.encode(), ("127.0.0.1", port))
PY
}

received() { # received <python filter on r> -> count
	[ -f "$RECV" ] || { echo 0; return; }
	python3 -I - "$RECV" "$1" <<'PY'
import json, sys
print(sum(1 for l in open(sys.argv[1]) if (lambda r: eval(sys.argv[2]))(json.loads(l))))
PY
}

# the "result" of an MI call, as JSON
result() { json_get "$1" 'json.dumps(r["result"])'; }
status() { result "$(mi webhook_status)"; }
st() { json_get "$(status)" "r['$1']"; }

# until <seconds> <command...>: retry a check
until_ok() {
	local t=$1 i=0; shift
	while ! "$@" >/dev/null 2>&1; do
		[ $i -ge $((t * 10)) ] && return 1
		sleep 0.1; i=$((i+1))
	done
}
eq() { [ "$($1 "${@:2:$#-2}")" = "${@: -1}" ]; } # eq <cmd> [args] <expected>
reset() { : > "$RECV"; }
SECTION=0
keep_log() { SECTION=$((SECTION+1)); cp "$WORK/opensips.log" "$WORK/opensips.$SECTION.log"; } # for KEEP_WORK=1

URL="http://127.0.0.1:$HTTP_PORT"
MOD="loadmodule \"$(contrib_so rust_http_webhook)\""
ROUTE='
route {
	if ($rU == "stats") {
		webhook_stats();
		xlog("L_ERR", "STATS $var(webhook_stats)\n");
		webhook_prometheus();
		xlog("L_ERR", "PROM $var(webhook_prom)\n");
		exit;
	}
	webhook("{\"m\":\"$rm\",\"ci\":\"$ci\",\"note\":\"a\\\\b \\\"q\\\"\"}");
	xlog("L_ERR", "HOOK $rm rc=$rc\n");
	exit;
}'

# ── 1. delivery, filter, counters ────────────────────────────────

echo "== 1. delivery"
reset
start_opensips "$MOD
modparam(\"rust_http_webhook\", \"url\", \"$URL/ok\")
modparam(\"rust_http_webhook\", \"headers\", \"X-Token: t\\\\1 | X-Src: e2e\")
modparam(\"rust_http_webhook\", \"method_filter\", \"options, message\")
$ROUTE" || exit 1
sip OPTIONS a 20
sip INFO a 5
until_ok 5 eq received 'r["path"]=="/ok"' 20
check "20 payloads delivered" eq received 'r["path"]=="/ok"' 20
check "payload intact (backslash, quotes)" eq received \
	'r["body"].startswith("{\"m\":\"OPTIONS\"") and r["body"].endswith(",\"note\":\"a\\\\b \\\"q\\\"\"}")' 20
check "content type and custom headers" eq received \
	'r["headers"].get("content-type")=="application/json" and r["headers"].get("x-token")=="t\\1" and r["headers"].get("x-src")=="e2e"' 20
check "INFO filtered, never sent" eq received '"INFO" in r["body"]' 0
until_ok 5 eq st delivered 20
check "MI: sent 20, delivered 20, filtered 5, failed 0, queue_depth 0" \
	eq json_get "$(status)" '(r["sent"],r["delivered"],r["filtered"],r["failed"],r["dropped"],r["queue_depth"])' "(20, 20, 5, 0, 0, 0)"
check "native statistic delivered = 20" \
	eq json_get "$(result "$(mi get_statistics '{"statistics":["rust_http_webhook:"]}')")" 'r["rust_http_webhook:delivered"]' 20
for i in 1 2 3 4; do sip MESSAGE stats; sleep 0.1; done  # spaced: worker log lines do not interleave
stats_lines() { grep -o 'STATS .*' "$WORK/opensips.log" | grep -c "$1"; }
until_ok 5 eq stats_lines STATS 4
check "webhook_stats(): totals of every worker in every worker" eq stats_lines '"delivered":20' 4
check "webhook_prometheus(): delivered counter and queue_depth gauge" \
	bash -c "grep -q '^opensips_webhook_delivered 20\$' '$WORK/opensips.log' && grep -q '^# TYPE opensips_webhook_queue_depth gauge\$' '$WORK/opensips.log'"
check "no panic, no crash" log_clean
stop_opensips; keep_log

# ── 2. failures, retries, log_errors ─────────────────────────────

echo "== 2. failures"
reset
E2E_WORKERS=1 start_opensips "$MOD
modparam(\"rust_http_webhook\", \"url\", \"$URL/fail, $URL/missing\")
modparam(\"rust_http_webhook\", \"max_retries\", 2)
modparam(\"rust_http_webhook\", \"retry_delay_ms\", 100)
modparam(\"rust_http_webhook\", \"log_errors\", 1)
$ROUTE" || exit 1
sip OPTIONS a 3
until_ok 8 eq st queue_depth 0
until_ok 8 eq st failed 6
check "5xx retried: 3 payloads x 3 attempts" eq received 'r["path"]=="/fail"' 9
check "404 not retried: 3 attempts" eq received 'r["path"]=="/missing"' 3
check "MI: failed 6, retried 6, exhausted 3, 5xx 9, 4xx 3, delivered 0" \
	eq json_get "$(status)" '(r["failed"],r["retried"],r["retry_exhausted"],r["errors_5xx"],r["errors_4xx"],r["delivered"])' "(6, 6, 3, 9, 3, 0)"
sip OPTIONS a 1   # the worker logs what its dispatcher queued
until_ok 5 grep -q 'returned 404' "$WORK/opensips.log"
check "log_errors: 500 logged" grep -q "rust_http_webhook.*$URL/fail.*returned 500" "$WORK/opensips.log"
check "log_errors: 404 logged" grep -q "rust_http_webhook.*$URL/missing.*returned 404" "$WORK/opensips.log"
check "no panic, no crash" log_clean
stop_opensips; keep_log

# ── 3. the bound and the timeout ─────────────────────────────────

echo "== 3. max_queue"
reset
E2E_WORKERS=1 start_opensips "$MOD
modparam(\"rust_http_webhook\", \"url\", \"$URL/slow\")
modparam(\"rust_http_webhook\", \"max_queue\", 2)
modparam(\"rust_http_webhook\", \"http_timeout\", 1)
$ROUTE" || exit 1
sip OPTIONS a 5
until_ok 3 eq st dropped 3
check "2 taken, 3 dropped while the endpoint hangs" \
	eq json_get "$(status)" '(r["sent"],r["dropped"],r["queue_depth"])' "(2, 3, 2)"
check "webhook() returns -1 on a drop" bash -c "[ \$(grep -c 'HOOK OPTIONS rc=-1' '$WORK/opensips.log') -eq 3 ]"
until_ok 4 eq st queue_depth 0
check "timeout ends the wait: failed 2, errors_timeout 2" \
	eq json_get "$(status)" '(r["failed"],r["errors_timeout"],r["queue_depth"])' "(2, 2, 0)"
sip OPTIONS a 1
until_ok 3 eq st sent 3
check "room comes back" eq st dropped 3
check "no panic, no crash" log_clean
stop_opensips; keep_log

# ── 4. batching ──────────────────────────────────────────────────

echo "== 4. batching"
reset
E2E_WORKERS=1 start_opensips "$MOD
modparam(\"rust_http_webhook\", \"url\", \"$URL/ok\")
modparam(\"rust_http_webhook\", \"batch_size\", 3)
modparam(\"rust_http_webhook\", \"batch_timeout_ms\", 300)
$ROUTE" || exit 1
sip OPTIONS a 4
until_ok 5 eq st queue_depth 0
until_ok 3 eq received 'True' 2
check "two requests: a JSON array of 3, then of 1" \
	eq received '__import__("json").loads(r["body"]).__len__() in (3, 1)' 2
check "every payload delivered" eq st sent 4
check "no panic, no crash" log_clean
stop_opensips; keep_log

# ── 5. TLS ───────────────────────────────────────────────────────

echo "== 5. tls_ca_file"
reset
E2E_WORKERS=1 start_opensips "$MOD
modparam(\"rust_http_webhook\", \"url\", \"https://127.0.0.1:$HTTPS_PORT/ok\")
modparam(\"rust_http_webhook\", \"tls_ca_file\", \"$WORK/ca.pem\")
$ROUTE" || exit 1
sip OPTIONS a 2
until_ok 5 eq st delivered 2
check "trusted CA: delivered over TLS" eq received 'r["tls"] and r["path"]=="/ok"' 2
stop_opensips
reset
E2E_WORKERS=1 start_opensips "$MOD
modparam(\"rust_http_webhook\", \"url\", \"https://127.0.0.1:$HTTPS_PORT/ok\")
$ROUTE" || exit 1
sip OPTIONS a 1
until_ok 5 eq st failed 1
check "unknown CA: refused, nothing received" eq received 'True' 0
check "no panic, no crash" log_clean
stop_opensips; keep_log

# ── 6. bad parameters ────────────────────────────────────────────

echo "== 6. bad parameters"
bad_start() { # bad_start <modparam lines> <expected log text>
	start_opensips "$MOD
$1
$ROUTE" >/dev/null 2>&1
	local rc=$?
	stop_opensips
	[ $rc -ne 0 ] && grep -q "$2" "$WORK/opensips.log"
}
check "url must be http(s)" bad_start "modparam(\"rust_http_webhook\", \"url\", \"ftp://127.0.0.1/x\")" "not an http"
check "header without ':' refused" bad_start \
	"modparam(\"rust_http_webhook\", \"url\", \"$URL/ok\")
modparam(\"rust_http_webhook\", \"headers\", \"X-Broken\")" "has no ':'"
check "unreadable tls_ca_file refused" bad_start \
	"modparam(\"rust_http_webhook\", \"url\", \"$URL/ok\")
modparam(\"rust_http_webhook\", \"tls_ca_file\", \"$WORK/none.pem\")" "tls_ca_file"

finish
