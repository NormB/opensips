#!/bin/bash
#
# Runtime smoke test for the Rust contrib modules.
#
# For every module: generate a minimal cfg, check it with `opensips -C`,
# start OpenSIPS from this source tree, send a SIP OPTIONS with sipsak
# and require the 200 reply that the route only sends after the module's
# function ran. The log must be free of crashes and module errors.
#
# Prerequisites (from the top of the source tree):
#     make all
#     make modules="modules-contrib/rust modules-contrib/rust_acl ..." modules-contrib
#     (cd modules-contrib && cargo build --release -p my-opensips-handler)
#
# Usage:
#     modules-contrib/rust/tests/smoke.sh [module ...]
#
# Exit status is the number of failed modules.

set -u

TOP=$(cd "$(dirname "$0")/../../.." && pwd)
BIN="$TOP/opensips"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rust-smoke.XXXXXX")
PORT=${SMOKE_PORT:-25060}
ALL="rust rust_async rust_acl rust_concurrent_calls rust_credit_check rust_http_webhook rust_sst rust_refer_handler"

PASS=0
FAIL=0
FAILED=()
OPENSIPS_PID=

cleanup() {
	[ -n "$OPENSIPS_PID" ] && kill "$OPENSIPS_PID" 2>/dev/null
	[ -n "${HTTP_PID:-}" ] && kill "$HTTP_PID" 2>/dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "PASS: $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED+=("$1"); }

# A local HTTP endpoint that answers every POST/GET with a small JSON
# body; the webhook and credit-check modules talk to it.
start_http() {
	HTTP_PORT=$((PORT + 1000))
	python3 -I -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def _ok(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        body = b"{\"balance\": 100.0, \"rate\": 0.01, \"allowed\": true}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = _ok
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
' "$HTTP_PORT" &
	HTTP_PID=$!
}

# Per-module cfg fragments: extra module loads, modparams, and the route
# statement(s) under test. The route replies 200 only after they ran.
module_cfg() {
	local m=$1
	MODS=""; PARAMS=""; CALL=""; ROUTES=""; SO=$m; EXPECT='[-0-9]+' 
	case $m in
	rust)
		PARAMS='modparam("rust", "max_rate", 100)'
		CALL='check_rate(); $var(rc) = $rc;'
		;;
	rust_async)
		# async(rust_exec()) through TM: the example user script opens a
		# socket to the HTTP stub and the reactor resumes into route[done]
		SO=rust
		SCRIPT="$TOP/modules-contrib/target/release/libmy_opensips_handler.so"
		[ -f "$SCRIPT" ] || return 2
		PARAMS="modparam(\"rust\", \"script_name\", \"$SCRIPT\")"
		CALL="async(rust_exec(\"http_query\", \"http://127.0.0.1:$HTTP_PORT/q\"), done); exit;"
		EXPECT=200
		ROUTES='route[done] {
	sl_send_reply(200, "smoke rc=$avp(http_status)");
	exit;
}'
		;;
	rust_acl)
		printf '203.0.113.66\n' > "$WORK/block.txt"
		PARAMS="modparam(\"rust_acl\", \"blocklist_file\", \"$WORK/block.txt\")"
		CALL='if (check_blocklist("$si")) $var(rc) = 1; else $var(rc) = -1;'
		;;
	rust_concurrent_calls)
		MODS='loadmodule "dialog.so"'
		printf 'alice,5\n' > "$WORK/limits.csv"
		PARAMS="modparam(\"rust_concurrent_calls\", \"limits_file\", \"$WORK/limits.csv\")"
		CALL='check_concurrent("alice"); $var(rc) = $rc;'
		;;
	rust_credit_check)
		PARAMS="modparam(\"rust_credit_check\", \"billing_url\", \"http://127.0.0.1:$HTTP_PORT/credit\")"
		CALL='credit_check("alice"); $var(rc) = $rc;'
		;;
	rust_http_webhook)
		PARAMS="modparam(\"rust_http_webhook\", \"url\", \"http://127.0.0.1:$HTTP_PORT/hook\")"
		CALL='webhook("{\"m\":\"$rm\"}"); $var(rc) = $rc;'
		;;
	rust_sst)
		MODS='loadmodule "dialog.so"'
		CALL='sst_check("1800", "90"); $var(rc) = $rc;'
		;;
	rust_refer_handler)
		MODS='loadmodule "dialog.so"'
		CALL='check_transfer_target("sip:bob@example.com"); $var(rc) = $rc;'
		;;
	*)
		return 1
		;;
	esac
}

write_cfg() {
	local m=$1 cfg=$2
	cat > "$cfg" <<EOF
log_level = 3
stderror_enabled = yes
syslog_enabled = no
udp_workers = 2
socket = udp:127.0.0.1:$PORT

mpath = "$TOP/modules/"
loadmodule "proto_udp.so"
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "signaling.so"
$MODS
loadmodule "$TOP/modules-contrib/$SO/$SO.so"
$PARAMS

route {
	$CALL
	sl_send_reply(200, "smoke rc=\$var(rc)");
	exit;
}
$ROUTES
EOF
}

run_module() {
	local m=$1 cfg="$WORK/$1.cfg" log="$WORK/$1.log"

	module_cfg "$m"
	case $? in
	0) ;;
	2) fail "$m: example user script not built (cargo build --release -p my-opensips-handler)"; return ;;
	*) fail "$m: unknown module"; return ;;
	esac
	if [ ! -f "$TOP/modules-contrib/$SO/$SO.so" ]; then
		fail "$m: $SO.so not built"
		return
	fi
	write_cfg "$m" "$cfg"

	if ! "$BIN" -C -f "$cfg" > "$log" 2>&1; then
		fail "$m: cfg check failed"
		sed 's/^/    /' "$log" | tail -15
		return
	fi

	"$BIN" -F -f "$cfg" -m 64 -M 8 -w "$WORK" > "$log" 2>&1 &
	OPENSIPS_PID=$!
	local i=0
	until grep -q 'udp_init_listener' "$log" 2>/dev/null || ! kill -0 "$OPENSIPS_PID" 2>/dev/null || [ $i -ge 50 ]; do
		sleep 0.2; i=$((i+1))
	done
	sleep 0.5

	local reply
	reply=$(sipsak -vv -s "sip:smoke@127.0.0.1:$PORT" 2>&1)

	kill "$OPENSIPS_PID" 2>/dev/null
	wait "$OPENSIPS_PID" 2>/dev/null
	OPENSIPS_PID=

	if ! grep -qE "SIP/2.0 200 smoke rc=($EXPECT)\b" <<<"$reply"; then
		fail "$m: no 200 reply with rc=$EXPECT from the route"
		grep -m1 '^SIP/2.0' <<<"$reply" | sed 's/^/    got: /' 
		sed 's/^/    /' "$log" | tail -20
		return
	fi
	if grep -v set_core_dump "$log" | grep -E 'CRITICAL|segfault|SIGSEGV|core dumped|panicked|ERROR:(rust|core)' >/dev/null; then
		fail "$m: errors in log"
		grep -v set_core_dump "$log" | grep -E "CRITICAL|segfault|SIGSEGV|core dumped|panicked|ERROR" | sed 's/^/    /' | head -10
		return
	fi
	if grep -qE '\[[0-9]+\] [A-Z]+:.*\[[0-9]+\] [A-Z]+:' "$log"; then
		fail "$m: log records run together (missing newline)"
		grep -E '\[[0-9]+\] [A-Z]+:.*\[[0-9]+\] [A-Z]+:' "$log" | head -2 | cut -c1-200 | sed 's/^/    /'
		return
	fi
	pass "$m ($(grep -o "smoke rc=[-0-9]*" <<<"$reply" | head -1))"
}

if [ ! -x "$BIN" ]; then
	echo "opensips binary not found at $BIN (run make all first)" >&2
	exit 1
fi

start_http
sleep 0.3

for m in ${@:-$ALL}; do
	run_module "$m"
done

echo
echo "passed: $PASS  failed: $FAIL ${FAILED[*]:+(${FAILED[*]})}"
exit "$FAIL"
