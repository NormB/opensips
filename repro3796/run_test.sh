#!/bin/bash
set +e
cd /home/gator/Development/opensips-repro
CFG=/tmp/b2brepro/repro.cfg
LOG=/tmp/b2brepro/fixtest_osips.log
pkill -f 'opensips -f /tmp/b2brepro/repro.cfg' 2>/dev/null
pkill -f 'b2brepro/httpd.py' 2>/dev/null
sleep 1
rm -f /tmp/b2brepro/core.* 2>/dev/null
ulimit -c unlimited
# http stub
python3 /tmp/b2brepro/httpd.py >/tmp/b2brepro/httpd.out 2>&1 &
HTTP=$!
sleep 1
# opensips (foreground debug, no daemon), logs to file
./opensips -f "$CFG" -D >"$LOG" 2>&1 &
OS=$!
sleep 3
if ! kill -0 $OS 2>/dev/null; then echo "OPENSIPS FAILED TO START"; tail -10 "$LOG"; kill $HTTP 2>/dev/null; exit 2; fi
echo "--- opensips up (pid $OS); sending INVITE ---"
python3 /tmp/b2brepro/send_invite.py
sleep 2
echo "=== log markers ==="
grep -nE "RESUME route entered|calling b2b_init|SURVIVED|aborting|signal 6|core was generated|bad pointer" "$LOG"
echo "=== opensips still alive? ==="
if kill -0 $OS 2>/dev/null; then echo "YES - opensips PID $OS alive (NO CRASH)"; else echo "NO - opensips died"; fi
echo "=== any core? ==="
ls -la /tmp/b2brepro/core.* 2>/dev/null || echo "(no core generated)"
# cleanup
kill $OS 2>/dev/null; pkill -f 'opensips -f /tmp/b2brepro/repro.cfg' 2>/dev/null
kill $HTTP 2>/dev/null
