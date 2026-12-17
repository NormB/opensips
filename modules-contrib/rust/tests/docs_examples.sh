#!/bin/bash
#
# Every ```opensips block in the Rust modules' README.md files must pass
# `opensips -C`. A block gets the usual header (listener, sl, tm,
# signaling, mi_fifo), its module's loadmodule unless it loads the module
# itself (any loadmodule "rust_*.so" is pointed at the contrib build), and
# an empty main route unless it has one. Fragments that cannot stand
# alone belong in ```text blocks.
#
# Usage: docs_examples.sh [module...]   (default: every Rust module)

set -u
. "$(dirname "$0")/lib.sh"

MODS=("$@")
[ ${#MODS[@]} -gt 0 ] || MODS=(rust rust_acl rust_concurrent_calls rust_credit_check \
	rust_http_webhook rust_refer_handler rust_sst)

for m in "${MODS[@]}"; do
	readme="$TOP/modules-contrib/$m/README.md"
	if [ ! -f "$readme" ]; then fail "$m: no README.md"; continue; fi
	rm -f "$WORK"/block.*
	python3 -I - "$readme" "$WORK/block" <<'PY'
import sys
lines, out, n, cur = open(sys.argv[1]).read().splitlines(), sys.argv[2], 0, None
for l in lines:
    s = l.strip()
    if cur is None and s == "```opensips":
        cur = []
    elif cur is not None and s.startswith("```"):
        n += 1
        open(f"{out}.{n:03d}", "w").write("\n".join(cur) + "\n")
        cur = None
    elif cur is not None:
        cur.append(l)
PY
	set -- "$WORK"/block.*
	if [ ! -e "$1" ]; then fail "$m: no \`\`\`opensips example"; continue; fi
	for b in "$@"; do
		n=${b##*.}
		body=$(sed -E "s#loadmodule \"(rust[a-z_]*)\.so\"#loadmodule \"$TOP/modules-contrib/\1/\1.so\"#" "$b")
		grep -q "loadmodule \"[^\"]*/$m.so\"" <<<"$body" || body="loadmodule \"$(contrib_so "$m")\"
$body"
		grep -qE '^[[:space:]]*route[[:space:]]*\{' <<<"$body" || body="$body
route { exit; }"
		cat > "$WORK/check.cfg" <<CFG
log_level = 2
stderror_enabled = yes
syslog_enabled = no
socket = udp:127.0.0.1:$PORT
mpath = "$TOP/modules/"
loadmodule "proto_udp.so"
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "signaling.so"
$body
CFG
		if "$BIN" -C -f "$WORK/check.cfg" > "$WORK/check.log" 2>&1; then
			pass "$m: example $n"
		else
			fail "$m: example $n"
			grep -E 'ERROR|CRITICAL' "$WORK/check.log" | head -5 | sed 's/^/    /'
		fi
	done
done
finish
