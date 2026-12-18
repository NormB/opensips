# Runtime test helpers for the vcon module (pattern of feature/rust's
# rust/tests/lib.sh).  Source it, then:
#     start_opensips "<cfg body>"     module loads/params + routes
#     mi <command> [json-params]      prints the JSON-RPC reply
#     stop_opensips
# Everything lives in a private work directory, removed on exit
# (KEEP_WORK=1 keeps it).

TOP=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN="$TOP/opensips"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vcon-e2e.XXXXXX")
PORT=${E2E_PORT:-27160}
UAS_PORT=$((PORT + 1))
UAC_PORT=$((PORT + 2))
HTTP_PORT=$((PORT + 3))
OPENSIPS_PID=
PASS=0
FAIL=0
ulimit -c 0

cleanup() {
	[ -n "$OPENSIPS_PID" ] && kill "$OPENSIPS_PID" 2>/dev/null
	pkill -f "[s]ipp.*-p $UAS_PORT" 2>/dev/null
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

write_cfg() { # write_cfg <file> <body>
	cat > "$1" <<CFG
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
loadmodule "rr.so"
loadmodule "dialog.so"
loadmodule "signaling.so"
loadmodule "sipmsgops.so"
loadmodule "cfgutils.so"
loadmodule "$TOP/modules-contrib/vcon/vcon.so"

$2
CFG
}

# start_refused <body> <message>: opensips must refuse to start (mod_init
# runs only at start-up, not under -C) and log <message>
start_refused() {
	write_cfg "$WORK/refused.cfg" "$1"
	timeout 15 "$BIN" -F -f "$WORK/refused.cfg" -m 64 -M 8 -w "$WORK" > "$WORK/refused.log" 2>&1
	local rc=$?
	[ $rc -ne 0 ] && [ $rc -ne 124 ] && grep -qF -- "$2" "$WORK/refused.log"
}

# cfg_check <body>: 0 when opensips -C accepts the cfg (output in check.log)
cfg_check() {
	write_cfg "$WORK/check.cfg" "$1"
	"$BIN" -C -f "$WORK/check.cfg" > "$WORK/check.log" 2>&1
}

start_opensips() {
	local cfg="$WORK/opensips.cfg"
	mkfifo "$WORK/mi_reply" 2>/dev/null
	write_cfg "$cfg" "$1"
	if ! "$BIN" -C -f "$cfg" > "$WORK/check.log" 2>&1; then
		echo "cfg check failed:"; tail -15 "$WORK/check.log"
		return 1
	fi
	"$BIN" -F -f "$cfg" -m 64 -M 8 -w "$WORK" >> "$WORK/opensips.log" 2>&1 &
	OPENSIPS_PID=$!
	local i=0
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

# mi <command> [params-json]: print the JSON-RPC reply
mi() {
	local params=${2:-[]}
	printf ':mi_reply:{"jsonrpc":"2.0","method":"%s","id":1,"params":%s}\n' "$1" "$params" > "$WORK/mi.fifo" &
	local writer=$!
	timeout 5 cat "$WORK/mi_reply"
	wait "$writer"
}

json_get() { # json_get '<json>' '<python expression on r>'
	python3 -I -c 'import json,sys; r=json.loads(sys.argv[1]); print(eval(sys.argv[2]))' "$1" "$2"
}

vstat() { # vstat <name>: value of the vcon:<name> statistic
	json_get "$(mi get_statistics '[["vcon:"]]')" "r['result'].get('vcon:$1')"
}

log_clean() {
	! grep -E 'segfault|SIGSEGV|core dumped|CRITICAL:core:sig|exited by a signal (4|6|7|8|11)$' "$WORK/opensips.log"
}

# uas <scenario.xml> <calls>: a SIPp UAS in the background
uas() {
	sipp -sf "$HERE/sipp/$1" -i 127.0.0.1 -p "$UAS_PORT" -m "$2" -bg \
		-trace_err -error_file "$WORK/uas-err.log" > /dev/null 2>&1
	sleep 0.3
}

# uac <ruri-user> [call-ms]: one call from test/sipp/uac.xml; 0 on success
uac() {
	timeout 30 sipp 127.0.0.1:"$PORT" -sf "$HERE/sipp/uac.xml" -s "$1" -i 127.0.0.1 -p "$UAC_PORT" \
		-m 1 -d "${2:-500}" -timeout 20 -timeout_error \
		-trace_err -error_file "$WORK/uac-err.log" > /dev/null 2>&1
}

# wait_vcon <n> [seconds]: wait until the spool holds n finished vCons
wait_vcon() {
	local i=0 max=$(( ${2:-5} * 10 ))
	while [ "$(ls "$WORK/spool"/*.vcon 2>/dev/null | wc -l)" -lt "$1" ]; do
		[ $i -ge $max ] && return 1
		sleep 0.1; i=$((i+1))
	done
}

# vcon_assert <file> <python expr on v>...: schema-valid core-05, strict
# members, and every expression true
vcon_assert() {
	python3 -I "$HERE/vcon_assert.py" "$@"
}
