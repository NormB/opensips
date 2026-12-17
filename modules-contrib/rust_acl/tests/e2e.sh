#!/bin/bash
#
# rust_acl through a 4-worker OpenSIPS: requests land on any worker, so
# everything below must hold in every worker, and in the MI process.
#
#  1. File lists (match_mode auto, a typed IP file, an allowlist) and
#     check_access() with the allowlist-first policy.
#  2. auto_block()/auto_allow() made in one worker apply in all; a huge
#     TTL works (no overflow).
#  3. blocklist_reload() in the script, and the blocklist_reload MI
#     command, reload every worker; entries_blocklist is the new size.
#  4. track_counters: hits from all workers, more than a handful of
#     entries; MI blocklist_show and access_entry_stats() report them.
#  5. access_stats()/access_prometheus() report all workers;
#     publish_events logs events.
#
# Needs: make all, the contrib build of rust_acl, sipp.

set -u
. "$(dirname "$0")/../../rust/tests/lib.sh"

UAC_PORT=$((PORT + 1))

printf '# generic\nscanner.example.org\n198.18.0.0/15\nsipvicious*\n' > "$WORK/block.txt"
printf '192.0.2.66\n' > "$WORK/block_ip.txt"
printf 'trusted.example.org\n' > "$WORK/allow.txt"
for i in $(seq 1 12); do echo "bad$i.example.net"; done >> "$WORK/block.txt"

start_opensips "
loadmodule \"$(contrib_so rust_acl)\"
modparam(\"rust_acl\", \"blocklist_file\", \"$WORK/block.txt\")
modparam(\"rust_acl\", \"blocklist_ip_file\", \"$WORK/block_ip.txt\")
modparam(\"rust_acl\", \"allowlist_file\", \"$WORK/allow.txt\")
modparam(\"rust_acl\", \"match_mode\", \"auto\")
modparam(\"rust_acl\", \"track_counters\", \"1\")
modparam(\"rust_acl\", \"publish_events\", 1)

route {
	\$var(arg) = \$hdr(X-Arg);
	if (\$rU == \"block\") {
		check_blocklist(\$var(arg));
	} else if (\$rU == \"ip\") {
		check_blocklist_ip(\$var(arg));
	} else if (\$rU == \"access\") {
		check_access(\$var(arg));
	} else if (\$rU == \"autoblock\") {
		auto_block(\$var(arg), \$hdr(X-TTL));
	} else if (\$rU == \"autoallow\") {
		auto_allow(\$var(arg), \$hdr(X-TTL));
	} else if (\$rU == \"reload\") {
		blocklist_reload();
	} else if (\$rU == \"reloadcheck\") {
		blocklist_reload();
		xlog(\"L_ERR\", \"T reloadrc \$var(arg) rc=\$rc\n\");
		check_blocklist(\$var(arg));
	} else if (\$rU == \"stats\") {
		access_stats();
		access_entry_stats();
		access_prometheus();
		xlog(\"L_ERR\", \"T STATS \$var(acl_stats)\n\");
		xlog(\"L_ERR\", \"T ENTRIES \$var(acl_entry_stats)\n\");
		xlog(\"L_ERR\", \"T PROM \$var(acl_prom)\n\");
	}
	xlog(\"L_ERR\", \"T \$rU \$var(arg) rc=\$rc\n\");
	send_reply(200, \"OK\");
}
" || exit 1

# req <user> [arg] [ttl]: one OPTIONS, the module's answer in the log
N=0
req() {
	N=$((N + 1))
	cat > "$WORK/req.xml" <<EOF
<?xml version="1.0" encoding="ISO-8859-1" ?>
<scenario name="one request">
  <send><![CDATA[
OPTIONS sip:$1@[remote_ip]:[remote_port] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:t@[local_ip]:[local_port]>;tag=[pid]
To: <sip:$1@[remote_ip]:[remote_port]>
Call-ID: [call_id]
CSeq: 1 OPTIONS
Max-Forwards: 70
X-Arg: ${2:-}
X-TTL: ${3:-}
Content-Length: 0

]]></send>
  <recv response="200"/>
</scenario>
EOF
	sipp "127.0.0.1:$PORT" -i 127.0.0.1 -p "$UAC_PORT" -m 1 -timeout 5 -timeout_error \
		-sf "$WORK/req.xml" -cid_str "req-$N-%u" > /dev/null 2>&1
}
# answers <user> <arg>: the return codes logged for it, one per line
answers() { grep -a "T $1 $2 rc=" "$WORK/opensips.log" | sed 's/.*rc=//'; }
# workers <user> <arg>: how many processes answered it
workers() { grep -a "T $1 $2 rc=" "$WORK/opensips.log" | sed 's/^[^[]*\[\([0-9]*\)\].*/\1/' | sort -u | wc -l; }
# repeat <n> <user> <arg>: send it n times
repeat() { local i; for i in $(seq 1 "$1"); do req "$2" "$3"; done; }
# all_are <rc> <user> <arg>: every answer was rc, and there were some
all_are() { local a; a=$(answers "$2" "$3"); [ -n "$a" ] && [ -z "$(echo "$a" | grep -vx -- "$1")" ]; }
stat() { json_get "$(mi get_statistics '[["rust_acl:"]]')" "r[\"result\"][\"rust_acl:$1\"]"; }

# 1. the files
repeat 2 block scanner.example.org
repeat 2 block 198.19.4.4
repeat 2 block sipvicious-pv
repeat 2 block friend.example.org
repeat 2 ip 192.0.2.66
check "blocklist: exact entry" all_are -1 block scanner.example.org
check "blocklist: CIDR entry" all_are -1 block 198.19.4.4
check "blocklist: glob entry" all_are -1 block sipvicious-pv
check "blocklist: unlisted value passes" all_are 1 block friend.example.org
check "typed IP file" all_are -1 ip 192.0.2.66
repeat 2 access trusted.example.org
check "check_access(): allowlisted" all_are 1 access trusted.example.org

# 2. auto_block() in one worker, then checks spread over the workers
req autoblock 203.0.113.9 60
check "auto_block() accepted" all_are 1 autoblock 203.0.113.9
repeat 12 block 203.0.113.9
check "checks went to several workers" test "$(workers block 203.0.113.9)" -ge 2
check "auto_block() applies in every worker" all_are -1 block 203.0.113.9
req autoallow scanner.example.org 60
repeat 8 access scanner.example.org
check "auto_allow() overrides the blocklist in every worker" all_are 1 access scanner.example.org
req autoblock 203.0.113.10 18446744073709551615
check "auto_block() with a huge TTL" all_are 1 autoblock 203.0.113.10
req autoblock 203.0.113.11 soon
check "auto_block() with a bad TTL: -2" all_are -2 autoblock 203.0.113.11

# 3. reloads reach every worker
check "entries_blocklist at startup" test "$(stat entries_blocklist)" = 16
echo 198.51.100.7 >> "$WORK/block.txt"
req reload
check "blocklist_reload() in the script" all_are 1 reload ''
repeat 8 block 198.51.100.7
check "script reload applies in every worker" all_are -1 block 198.51.100.7
echo 198.51.100.8 >> "$WORK/block.txt"
mi blocklist_reload > /dev/null
repeat 8 block 198.51.100.8
check "MI reload applies in every worker" all_are -1 block 198.51.100.8
check "entries_blocklist is the new size" test "$(stat entries_blocklist)" = 18
check "reloads counted once each" test "$(stat reloads)" = 2

# a reload is all or nothing: a typed file that cannot be read leaves
# every list as it was, in the reloading worker too
echo 198.51.100.9 >> "$WORK/block.txt"
chmod 000 "$WORK/block_ip.txt"
req reloadcheck 198.51.100.9
check "failed reload returns -2" all_are -2 reloadrc 198.51.100.9
check "failed reload keeps the old lists in the reloading worker" all_are 1 reloadcheck 198.51.100.9
repeat 8 block 198.51.100.9
check "failed reload keeps the old lists everywhere" all_are 1 block 198.51.100.9
check "failed reload not counted" test "$(stat reloads)" = 2
chmod 644 "$WORK/block_ip.txt"
sed -i '$d' "$WORK/block.txt"

# 4. hit counters
for i in $(seq 1 12); do req block "bad$i.example.net"; done
show=$(mi blocklist_show)
check "blocklist_show: hits from every worker" \
	test "$(json_get "$show" '[e["hits"] for e in r["result"]["entries"] if e["pattern"] == "198.51.100.7"]')" = "[8]"
check "blocklist_show: more than 8 entries counted" \
	test "$(json_get "$show" 'len([e for e in r["result"]["entries"] if e.get("hits", 0) > 0])')" -ge 12

# 5. statistics and events
req stats
sj=$(grep -a 'T STATS' "$WORK/opensips.log" | tail -1 | sed 's/.*T STATS //')
check "access_stats(): every worker's checks" test "$(json_get "$sj" 'r["checked"]')" = "$(stat checked)"
check "access_stats(): auto_allowed counted" test "$(json_get "$sj" 'r["auto_allowed"]')" = 1
ej=$(grep -a 'T ENTRIES' "$WORK/opensips.log" | tail -1 | sed 's/.*T ENTRIES //')
check "access_entry_stats(): the most hit entry first" \
	test "$(json_get "$ej" '(r[0]["entry"], r[0]["count"])')" = "('198.51.100.7', 8)"
check "access_prometheus()" grep -aq "^rust_acl_checked $(stat checked)\$" "$WORK/opensips.log"
check "publish_events: blocked values logged" grep -aq 'EVENT E_ACL_BLOCKED .*203.0.113.9' "$WORK/opensips.log"
check "no crash or panic in the log" log_clean
stop_opensips
finish
