#!/bin/bash
#
# Without a Rust toolchain, `make modules-contrib` must skip the Rust
# modules with a notice instead of failing the whole contrib build.
#
# Usage: modules-contrib/rust/tests/build_skip.sh

set -u

TOP=$(cd "$(dirname "$0")/../../.." && pwd)
ALL="rust rust_acl rust_concurrent_calls rust_credit_check rust_http_webhook rust_refer_handler rust_sst"
FAIL=0

# The current PATH minus every directory that provides cargo.
NOCARGO_PATH=
IFS=: read -ra dirs <<<"$PATH"
for d in "${dirs[@]}"; do
	[ -x "$d/cargo" ] && continue
	NOCARGO_PATH="${NOCARGO_PATH:+$NOCARGO_PATH:}$d"
done
if PATH="$NOCARGO_PATH" command -v cargo >/dev/null; then
	echo "cannot hide cargo from PATH" >&2
	exit 1
fi

for m in $ALL; do
	out=$(cd "$TOP" && PATH="$NOCARGO_PATH" \
		make modules="modules-contrib/$m" modules-contrib 2>&1)
	rc=$?
	if [ $rc -ne 0 ]; then
		echo "FAIL: $m: make failed without cargo (rc=$rc)"
		grep -iE 'error|rust' <<<"$out" | head -3 | sed 's/^/    /'
		FAIL=$((FAIL+1))
	elif ! grep -q "\[skip\] $m.so" <<<"$out"; then
		echo "FAIL: $m: no [skip] notice"
		FAIL=$((FAIL+1))
	else
		echo "PASS: $m skipped"
	fi
done

echo
echo "failed: $FAIL"
exit "$FAIL"
