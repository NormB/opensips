#!/bin/bash
#
# rust.so through a 4-worker OpenSIPS:
#
#  1. check_rate(): one window per source IP for all workers together.
#  2. cache_save() / cache_lookup(): a route cached by one worker is
#     found by the others, and expires after cache_ttl.
#  3. counter_inc(): one counter for every process.
#  4. The sample configs in examples/ pass `opensips -C`.
#
# Needs: make all, the contrib build of rust.

set -u
. "$(dirname "$0")/lib.sh"

start_opensips "
loadmodule \"$(contrib_so rust)\"
modparam(\"rust\", \"max_rate\", 5)
modparam(\"rust\", \"window_seconds\", 60)
modparam(\"rust\", \"cache_ttl\", 2)

route {
	if (\$rU == \"rate\") {
		if (!check_rate()) exit;
		sl_send_reply(200, \"OK\");
		exit;
	}
	if (\$rU == \"count\") {
		counter_inc();
		sl_send_reply(200, \"count \$var(shared_count)\");
		exit;
	}
	if (\$rm == \"PUBLISH\") {
		\$du = \"sip:192.0.2.10:5070;transport=udp\";
		if (cache_save()) sl_send_reply(200, \"saved\");
		else sl_send_reply(500, \"not saved\");
		exit;
	}
	if (cache_lookup()) sl_send_reply(200, \"hit \$du\");
	else sl_send_reply(404, \"miss\");
	exit;
}" || exit 1

# ── 1. check_rate ────────────────────────────────────────────────
codes=$(sip_req OPTIONS rate 12 | cut -d' ' -f1 | sort | uniq -c | awk '{print $2"x"$1}' | tr '\n' ' ')
check "12 requests, max_rate 5: 5 pass, 7 get 429 ($codes)" [ "$codes" = "200x5 429x7 " ]

# ── 2. the route cache ───────────────────────────────────────────
check "cache_save() stores \$du" [ "$(sip_req PUBLISH alice)" = "200 saved" ]
hits=$(sip_req OPTIONS alice 8 | grep -c '^200 hit sip:192.0.2.10:5070;transport=udp$')
check "every worker finds it (8 of 8)" [ "$hits" = 8 ]
check "another user misses" [ "$(sip_req OPTIONS bob)" = "404 miss" ]
sleep 2.2
check "gone after cache_ttl" [ "$(sip_req OPTIONS alice)" = "404 miss" ]

# ── 3. counter_inc ───────────────────────────────────────────────
last=$(sip_req OPTIONS count 10 | tail -1)
check "one counter for every worker (10th request sees 10)" [ "$last" = "200 count 10" ]
check "no panic, no crash" log_clean
stop_opensips

# ── 4. sample configs ────────────────────────────────────────────
for cfg in "$TOP"/modules-contrib/rust/examples/*.cfg; do
	sed -e "s#^mpath *=.*#mpath=\"$TOP/modules/\"#" \
	    -e "s#loadmodule \"rust.so\"#loadmodule \"$(contrib_so rust)\"#" \
	    -e "s#^socket *=.*#socket=udp:127.0.0.1:$PORT#" "$cfg" > "$WORK/example.cfg"
	if "$BIN" -C -f "$WORK/example.cfg" > "$WORK/example.log" 2>&1; then
		pass "examples/$(basename "$cfg") passes opensips -C"
	else
		fail "examples/$(basename "$cfg") passes opensips -C"
		grep -E 'ERROR|CRITICAL' "$WORK/example.log" | head -3 | sed 's/^/    /'
	fi
done

finish
