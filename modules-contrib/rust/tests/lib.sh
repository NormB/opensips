# Shared helpers for the runtime tests of the Rust contrib modules.
#
# Source it from a test script, then:
#     start_opensips "<cfg body>"   # body: module loads/params + routes
#     mi <command> [json-params]    # prints the JSON-RPC result
#     stop_opensips
# The cfg header (listener, mpath, mi_fifo, core modules) is added here.
# Everything lives in a private work directory, removed on exit (kept
# with KEEP_WORK=1, for a look at the logs).

TOP=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
BIN="$TOP/opensips"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rust-e2e.XXXXXX")
PORT=${E2E_PORT:-27060}
OPENSIPS_PID=
BG_PIDS=()
PASS=0
FAIL=0

cleanup() {
	[ -n "$OPENSIPS_PID" ] && kill "$OPENSIPS_PID" 2>/dev/null
	for p in "${BG_PIDS[@]}"; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	if [ -n "${KEEP_WORK:-}" ]; then echo "work dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

pass() { echo "PASS: $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
check() { # check <description> <command...>
	local d=$1; shift
	if "$@"; then pass "$d"; else fail "$d"; fi
}
finish() {
	echo
	echo "passed: $PASS  failed: $FAIL"
	[ "$FAIL" -eq 0 ]
	exit $?
}

contrib_so() { echo "$TOP/modules-contrib/$1/$1.so"; }

start_opensips() {
	local body=$1 cfg="$WORK/opensips.cfg"
	mkfifo "$WORK/mi_reply" 2>/dev/null
	cat > "$cfg" <<EOF
log_level = 3
stderror_enabled = yes
syslog_enabled = no
udp_workers = ${E2E_WORKERS:-4}
socket = udp:127.0.0.1:$PORT

mpath = "$TOP/modules/"
loadmodule "proto_udp.so"
loadmodule "mi_fifo.so"
modparam("mi_fifo", "fifo_name", "$WORK/mi.fifo")
modparam("mi_fifo", "reply_dir", "$WORK/")
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "signaling.so"

$body
EOF
	if ! "$BIN" -C -f "$cfg" > "$WORK/check.log" 2>&1; then
		echo "cfg check failed:"; tail -15 "$WORK/check.log"
		return 1
	fi
	"$BIN" -F -f "$cfg" -m 64 -M 8 -w "$WORK" > "$WORK/opensips.log" 2>&1 &
	OPENSIPS_PID=$!
	local i=0
	# ready once MI answers and lists a SIP receiver (any worker count)
	until [ -p "$WORK/mi.fifo" ] && mi ps 2>/dev/null | grep -q 'SIP receiver'; do
		kill -0 "$OPENSIPS_PID" 2>/dev/null || { echo "opensips died:"; tail -20 "$WORK/opensips.log"; return 1; }
		[ $i -ge 100 ] && { echo "opensips did not start"; return 1; }
		sleep 0.1; i=$((i+1))
	done
	sleep 0.3
}

stop_opensips() {
	[ -n "$OPENSIPS_PID" ] || return 0
	kill "$OPENSIPS_PID" 2>/dev/null
	wait "$OPENSIPS_PID" 2>/dev/null
	OPENSIPS_PID=
}

# mi <command> [params-json]: print the "result" of a JSON-RPC MI call
mi() {
	local params=${2:-[]}
	printf ':mi_reply:{"jsonrpc":"2.0","method":"%s","id":1,"params":%s}\n' "$1" "$params" > "$WORK/mi.fifo" &
	local writer=$!
	timeout 5 cat "$WORK/mi_reply"
	wait "$writer"
}

# jq-less JSON field access: json_get '<json>' '<python expression on r>'
json_get() {
	python3 -I -c 'import json,sys; r=json.loads(sys.argv[1]); print(eval(sys.argv[2]))' "$1" "$2"
}

# no crashes and no Rust panics in the OpenSIPS log
log_clean() {
	! grep -E 'segfault|SIGSEGV|core dumped|panicked|CRITICAL:core:sig' "$WORK/opensips.log"
}
