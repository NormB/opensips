# rust_acl

File-based blocklist and allowlist for OpenSIPS scripts, with live reload, temporary entries shared by all workers, and optional database lists.

## Admin Guide

### Overview

*rust_acl* checks a string from the script (a source IP, a User-Agent,
a domain, or any other value) against a blocklist and an optional
allowlist read from plain text files. The script decides what to do
with the answer, for example reply `403` to a blocked source.

Each list is made of:

- a **generic file** ([blocklist_file](#blocklist_file-string),
  [allowlist_file](#allowlist_file-string)), checked by every check
  function;
- up to three **typed files** per list, for IP addresses, User-Agents
  and domains (for example
  [blocklist_ip_file](#blocklist_ip_file-string)). A typed check such as
  [check_blocklist_ip()](#check_blocklist_ipvalue) looks at its typed
  file and the generic file only, so a User-Agent pattern can never
  match an IP check. The untyped checks look at all files of the list;
- **temporary entries** added by the script with
  [auto_block()](#auto_blockvalue-ttl_secs) and
  [auto_allow()](#auto_allowvalue-ttl_secs), which expire after a TTL;
- with a module built with the `database` cargo feature, rows of an
  OpenSIPS `address` table (see [Database lists](#database-lists)).

[check_access()](#check_accessvalue) combines both lists according to
[access_policy](#access_policy-string); by default an allowlisted value
is allowed even if it is also blocklisted.

#### File format

One entry per line. Leading and trailing whitespace is removed; blank
lines and lines whose first non-blank character is `#` are skipped.
How an entry matches depends on [match_mode](#match_mode-string), which
applies to all files:

| match_mode | An entry matches a value when ... |
|---|---|
| `prefix` (default) | the value starts with the entry (case-sensitive) |
| `exact` | the value equals the entry (case-sensitive) |
| `regex` | the entry, a regular expression (Rust `regex` syntax, unanchored), matches the value. Use `(?i)` for case-insensitive, `^...$` to anchor |
| `cidr` | the entry is an IPv4 or IPv6 range (`192.0.2.0/24`, `2001:db8::/32`) and the value is an address inside it |
| `glob` | the entry is a pattern where `*` is any run of characters and `?` one character, compared case-insensitively (ASCII) |
| `auto` | the type is chosen per entry, see below |

In `auto` mode each entry is classified when the file is loaded, in
this order:

1. starts and ends with `/` (and has something between): a regular
   expression, without the slashes (`/^friendly-scanner/`);
2. ends in `/` and digits, with a `.` or `:` before the slash: a CIDR
   range (`198.18.0.0/15`); one that does not parse is used as an
   exact entry;
3. contains `*` or `?`: a glob (`*.example.net`, `sipvicious*`);
4. anything else: an exact, case-sensitive entry.

So one file can mix addresses, ranges, host names and patterns. Invalid
regular expressions and (in `cidr` mode) invalid ranges are skipped with
a warning; the rest of the file still loads. A value that is not an IP
address never matches a CIDR entry.

A missing or unreadable file stops OpenSIPS at startup.

#### Worker model and shared state

OpenSIPS workers are separate processes, and a request can be handled
by any of them. The module keeps per process only what is read-only,
and puts the rest in shared memory, allocated at startup:

- **The lists from the files** are loaded by every SIP worker and the
  MI process (each has its own copy, so a check takes no lock).
- **Reloads.** [blocklist_reload()](#blocklist_reload),
  [allowlist_reload()](#allowlist_reload) and the MI commands
  [blocklist_reload](#blocklist_reload-1) /
  [allowlist_reload](#allowlist_reload-1) re-read the files in the
  process that runs them and bump a shared generation number. Every
  other process compares that number before its next check (or MI
  command) and re-reads the files then. A reload is therefore seen by
  every worker, at the latest on the next request it handles.
- **Temporary entries** of [auto_block()](#auto_blockvalue-ttl_secs) and
  [auto_allow()](#auto_allowvalue-ttl_secs) live in two shared tables
  (room set by [max_auto_entries](#max_auto_entries-integer)): an entry
  added by one worker applies in all of them at once. Expiry times are
  Unix seconds; expired entries are purged at most every 30 seconds,
  and at once when a table is full.
- **Hit counters** ([track_counters](#track_counters-string)) are kept
  in one shared table (room set by
  [max_tracked_entries](#max_tracked_entries-integer)), so
  [access_entry_stats()](#access_entry_stats) and the MI `*_show`
  commands report the hits of all workers.
- **Statistics** are native OpenSIPS statistics, shared by all
  processes.

#### Database lists

The `database` cargo feature (off in the default build) adds entries
read from a table with the schema of the OpenSIPS `address` table (the
one the *permissions* module uses), from PostgreSQL, MySQL or SQLite.
The `db_*` parameters are always accepted, so a configuration works
with both builds, but **in the default build they have no effect**: a
set [db_url](#db_url-string) only logs a warning at startup, and
[acl_db_reload()](#acl_db_reload) returns `-1`.

To build the module with the feature, from the top of the source tree:

```bash
cd modules-contrib
OPENSIPS_SRC_DIR=$(cd .. && pwd) cargo build --release -p rust-acl --features database
cp target/release/librust_acl.so rust_acl/rust_acl.so
```

`make modules-contrib` builds without the feature and overwrites that
`.so`, so repeat the commands after it.

With the feature and [db_url](#db_url-string) set, every SIP worker and
the MI process connects to the database at startup (a pool of up to 2
connections each) and runs:

```text
SELECT ip, mask, port, proto, pattern, context_info, grp
  FROM <db_table> WHERE grp IN (<db_blocklist_group>, <db_allowlist_group>)
```

Rows with `grp` = [db_blocklist_group](#db_blocklist_group-string) are
blocklist entries, rows with
[db_allowlist_group](#db_allowlist_group-string) allowlist entries. Each
row becomes one entry, classified as in `auto` mode whatever
[match_mode](#match_mode-string) says:

- a non-empty `pattern`: a regular expression (the `pattern` value);
- else a `mask` below 32 (IPv4) or 128 (IPv6): the range `ip/mask`;
- else the exact `ip`.

Rows with an empty `ip` are skipped; `port`, `proto` and `context_info`
are not used. A failed connection or query at startup stops OpenSIPS; a
failed reload keeps the previous database lists.

The database lists are used by [check_access()](#check_accessvalue)
only; the `check_blocklist*()` and `check_allowlist*()` functions look
at the files and the temporary entries.

### Dependencies

#### OpenSIPS Modules

None. The examples below use `sl_send_reply()` from the *sl* module.

#### External Libraries or Applications

None at run time for the default build. Building needs a Rust
toolchain (cargo), which fetches the crates from crates.io; see
`modules-contrib/rust/README.md`.

With the `database` feature, the database drivers are compiled into the
module (no client library is needed), but a reachable PostgreSQL, MySQL
or SQLite database is.

### Exported Parameters

#### blocklist_file (string)

Path of the generic blocklist file. Required: OpenSIPS does not start
without it. Its entries are checked by every check function.

Default value is none (must be set).

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
```

#### allowlist_file (string)

Path of the generic allowlist file. Its entries are checked by every
allowlist check and by [check_access()](#check_accessvalue).

Default value is none (no generic allowlist).

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "allowlist_file", "/etc/opensips/allowlist.txt")
```

#### blocklist_ip_file (string)

Path of the IP blocklist file. Checked by
[check_blocklist_ip()](#check_blocklist_ipvalue),
[check_blocklist()](#check_blocklistvalue) and
[check_access()](#check_accessvalue).

Default value is none.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "blocklist_ip_file", "/etc/opensips/blocklist_ip.txt")
```

#### blocklist_ua_file (string)

Path of the User-Agent blocklist file. Checked by
[check_blocklist_ua()](#check_blocklist_uavalue),
[check_blocklist()](#check_blocklistvalue) and
[check_access()](#check_accessvalue).

Default value is none.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "blocklist_ua_file", "/etc/opensips/blocklist_ua.txt")
```

#### blocklist_domain_file (string)

Path of the domain blocklist file. Checked by
[check_blocklist_domain()](#check_blocklist_domainvalue),
[check_blocklist()](#check_blocklistvalue) and
[check_access()](#check_accessvalue).

Default value is none.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "blocklist_domain_file", "/etc/opensips/blocklist_domain.txt")
```

#### allowlist_ip_file (string)

Path of the IP allowlist file. Checked by
[check_allowlist_ip()](#check_allowlist_ipvalue),
[check_allowlist()](#check_allowlistvalue) and
[check_access()](#check_accessvalue).

Default value is none.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "allowlist_ip_file", "/etc/opensips/allowlist_ip.txt")
```

#### allowlist_ua_file (string)

Path of the User-Agent allowlist file. Checked by
[check_allowlist_ua()](#check_allowlist_uavalue),
[check_allowlist()](#check_allowlistvalue) and
[check_access()](#check_accessvalue).

Default value is none.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "allowlist_ua_file", "/etc/opensips/allowlist_ua.txt")
```

#### allowlist_domain_file (string)

Path of the domain allowlist file. Checked by
[check_allowlist_domain()](#check_allowlist_domainvalue),
[check_allowlist()](#check_allowlistvalue) and
[check_access()](#check_accessvalue).

Default value is none.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "allowlist_domain_file", "/etc/opensips/allowlist_domain.txt")
```

#### match_mode (string)

How file entries match: `prefix`, `exact`, `regex`, `cidr`, `glob` or
`auto` (see [File format](#file-format)). It applies to every file;
mix entry types in one file with `auto`. Any other value stops
OpenSIPS at startup.

Default value is `prefix`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "match_mode", "auto")
```

#### access_policy (string)

How [check_access()](#check_accessvalue) combines the lists. "In the
allowlist" means a match in any allowlist file, a live
[auto_allow()](#auto_allowvalue-ttl_secs) entry or the database
allowlist; "in the blocklist" likewise.

- `allowlist-first`: in the allowlist, allowed; else in the blocklist,
  blocked; else allowed.
- `blocklist-first`: in the blocklist, blocked; else allowed.
- `allowlist-only`: allowed only when in the allowlist; the blocklist
  is not consulted.
- `blocklist-only`: blocked only when in the blocklist; the allowlist
  is not consulted.

Any other value stops OpenSIPS at startup.

Default value is `allowlist-first`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "access_policy", "blocklist-first")
```

#### track_counters (string)

Set to `"1"` (spaces around it are ignored) to count, per list entry, how many checks it matched. The
counts are kept in shared memory and reported by
[access_entry_stats()](#access_entry_stats) and the MI
[blocklist_show](#blocklist_show) / [allowlist_show](#allowlist_show)
commands. Each counted entry takes a slot in a table of
[max_tracked_entries](#max_tracked_entries-integer); when it is full,
new entries are not counted. Matches of temporary entries are not
counted, and neither are entries longer than 256 bytes.

The parameter is a string: write `"1"`, quoted. Any other value
disables counting.

Default value is `"0"` (disabled).

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "track_counters", "1")
```

#### publish_events (integer)

Set to `1` to log an event line at NOTICE level for every decision:

- `E_ACL_BLOCKED` from every blocklist check that blocks, with payload
  `{"value":"...","source":"blocklist"}`, and from
  [check_access()](#check_accessvalue) when it blocks, with
  `{"value":"...","result":"blocked"}`;
- `E_ACL_ALLOWED` from [check_access()](#check_accessvalue) when it
  allows, with `{"value":"...","result":"allowed"}`.

A line looks like `EVENT E_ACL_BLOCKED {"value":"203.0.113.9","source":"blocklist"}`
and is meant for syslog or log shippers. These are log lines only, not
OpenSIPS EVI events: they cannot be subscribed to with
`event_route` or the event modules.

The parameter is an integer: write `1`, unquoted.

Default value is `0` (disabled).

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "publish_events", 1)
```

#### max_auto_entries (integer)

Room for live entries in each of the two temporary lists (one for
[auto_block()](#auto_blockvalue-ttl_secs), one for
[auto_allow()](#auto_allowvalue-ttl_secs)), in shared memory. When a
list is full even after expired entries are purged, the call returns
`-1` and logs an error. Must be positive.

Default value is `4096`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "max_auto_entries", 16384)
```

#### max_tracked_entries (integer)

Room for per-entry hit counters ([track_counters](#track_counters-string)),
in shared memory. Set it to at least the number of entries in your
files if every entry should be counted. Must be positive.

Default value is `1024`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "track_counters", "1")
modparam("rust_acl", "max_tracked_entries", 50000)
```

#### db_url (string)

Database URL; the driver is chosen by the scheme: `postgres://`,
`mysql://` or `sqlite://`. Setting it turns on the
[database lists](#database-lists). Needs the module built with the
`database` cargo feature; in the default build it is accepted and
ignored with a warning.

Default value is none (no database).

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "db_url", "postgres://opensips:secret@127.0.0.1/opensips")
```

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "db_url", "sqlite:///var/lib/opensips/acl.db")
```

#### db_table (string)

Table to read, with the columns of the OpenSIPS `address` table (`ip`,
`mask`, `port`, `proto`, `pattern`, `context_info`, `grp`). Needs the
`database` feature. The name goes into the query text, so it must be a
plain name of letters, digits and `_` (at most 128 bytes), optionally
qualified by a schema (`opensips.address`); any other name makes the
load fail with an error in the log.

Default value is `address`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "db_table", "acl_address")
```

#### db_blocklist_group (string)

The `grp` value of the blocklist rows, written as a string of digits.
A value that is not a number falls back to the default. Needs the
`database` feature.

Default value is `"1"`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "db_blocklist_group", "5")
```

#### db_allowlist_group (string)

The `grp` value of the allowlist rows, written as a string of digits.
A value that is not a number falls back to the default. Needs the
`database` feature.

Default value is `"2"`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "db_allowlist_group", "10")
```

#### db_reload_interval (string)

Seconds between database reloads, written as a string of digits; `"0"`
loads once at startup. There is no timer: each process checks, before
a check or MI command, whether its copy is older than the interval and
re-queries the database then, inside that request. An idle worker
therefore does not reload until it handles a request. Use
[acl_db_reload()](#acl_db_reload) for an immediate reload. Needs the
`database` feature.

Default value is `"0"`.

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "db_reload_interval", "300")
```

#### db_group (string)

Accepted for compatibility, but not used: the rows read are chosen by
[db_blocklist_group](#db_blocklist_group-string) and
[db_allowlist_group](#db_allowlist_group-string).

Default value is `"0"` (unused).

```opensips
modparam("rust_acl", "blocklist_file", "/etc/opensips/blocklist.txt")
modparam("rust_acl", "db_group", "0")
```

### Exported Functions

All functions can be used in REQUEST_ROUTE, FAILURE_ROUTE and
ONREPLY_ROUTE. String parameters accept variables (`"$si"`, `$ua`).

The check functions return a negative code for "blocked" / "not
listed", so `if (!check_blocklist(...))` is true for a blocked value.
`-2` (bad parameter, module not initialized in the process) is negative
too, so such a check fails closed.

#### check_blocklist(value)

Whether `value` is in the blocklist: any blocklist file (generic and
all typed files) or a live [auto_block()](#auto_blockvalue-ttl_secs)
entry. Database entries are not consulted here.

Counts `checked` and then `blocked` or `allowed`; with
[publish_events](#publish_events-integer), logs `E_ACL_BLOCKED` when
blocked.

Return codes:

- `1`: not in the blocklist;
- `-1`: in the blocklist;
- `-2`: missing parameter or internal error.

```opensips
route {
    if (!check_blocklist("$si")) {
        sl_send_reply(403, "Forbidden");
        exit;
    }
}
```

#### check_blocklist_ip(value)

As [check_blocklist()](#check_blocklistvalue), but only the
[blocklist_ip_file](#blocklist_ip_file-string) and the generic
blocklist file (plus the temporary entries) are consulted.

```opensips
route {
    if (!check_blocklist_ip("$si")) {
        sl_send_reply(403, "Forbidden");
        exit;
    }
}
```

#### check_blocklist_ua(value)

As [check_blocklist()](#check_blocklistvalue), but only the
[blocklist_ua_file](#blocklist_ua_file-string) and the generic
blocklist file (plus the temporary entries) are consulted.

```opensips
route {
    if (!check_blocklist_ua("$ua")) {
        sl_send_reply(403, "Forbidden");
        exit;
    }
}
```

#### check_blocklist_domain(value)

As [check_blocklist()](#check_blocklistvalue), but only the
[blocklist_domain_file](#blocklist_domain_file-string) and the generic
blocklist file (plus the temporary entries) are consulted.

```opensips
route {
    if (!check_blocklist_domain("$fd")) {
        sl_send_reply(403, "Forbidden");
        exit;
    }
}
```

#### check_allowlist(value)

Whether `value` is in the allowlist: any allowlist file (generic and
all typed files) or a live [auto_allow()](#auto_allowvalue-ttl_secs)
entry. Database entries are not consulted here. This function does not
change the statistics and logs no event.

Return codes:

- `1`: in the allowlist;
- `-1`: not in the allowlist;
- `-2`: missing parameter or internal error.

```opensips
route {
    if (check_allowlist("$si")) {
        xlog("L_INFO", "trusted source $si\n");
    }
}
```

#### check_allowlist_ip(value)

As [check_allowlist()](#check_allowlistvalue), but only the
[allowlist_ip_file](#allowlist_ip_file-string) and the generic
allowlist file (plus the temporary entries) are consulted.

```opensips
route {
    if (check_allowlist_ip("$si")) {
        xlog("L_INFO", "trusted IP $si\n");
    }
}
```

#### check_allowlist_ua(value)

As [check_allowlist()](#check_allowlistvalue), but only the
[allowlist_ua_file](#allowlist_ua_file-string) and the generic
allowlist file (plus the temporary entries) are consulted.

```opensips
route {
    if (check_allowlist_ua("$ua")) {
        xlog("L_INFO", "trusted agent $ua\n");
    }
}
```

#### check_allowlist_domain(value)

As [check_allowlist()](#check_allowlistvalue), but only the
[allowlist_domain_file](#allowlist_domain_file-string) and the generic
allowlist file (plus the temporary entries) are consulted.

```opensips
route {
    if (check_allowlist_domain("$fd")) {
        xlog("L_INFO", "trusted domain $fd\n");
    }
}
```

#### check_access(value)

One decision over both lists, by [access_policy](#access_policy-string):
all files of both lists, the temporary entries and, with the `database`
feature, the database lists.

Counts `checked` and then `allowed` or `blocked`; with
[publish_events](#publish_events-integer), logs `E_ACL_ALLOWED` or
`E_ACL_BLOCKED`. Hit counters are not updated by this function.

Return codes:

- `1`: allowed;
- `-1`: blocked;
- `-2`: missing parameter or internal error.

```opensips
route {
    if (!check_access("$si")) {
        sl_send_reply(403, "Forbidden");
        exit;
    }
}
```

#### blocklist_reload()

Re-reads the generic and typed blocklist files, here and (before their
next check) in every other process. Sets `entries_blocklist` to the new
total and counts `reloads`. If a file cannot be read, the error is
logged and the previous lists stay in use.

Return codes:

- `1`: reloaded;
- `-2`: a file could not be read.

```opensips
route {
    if ($rU == "acl-reload" && $si == "127.0.0.1") {
        blocklist_reload();
        sl_send_reply(200, "Reloaded");
        exit;
    }
}
```

#### allowlist_reload()

As [blocklist_reload()](#blocklist_reload), for the allowlist files;
sets `entries_allowlist`.

```opensips
route {
    if ($rU == "acl-reload" && $si == "127.0.0.1") {
        if (allowlist_reload())
            xlog("L_INFO", "allowlist reloaded\n");
        sl_send_reply(200, "Reloaded");
        exit;
    }
}
```

#### auto_block(value, ttl_secs)

Adds `value` to the temporary blocklist for `ttl_secs` seconds, for
every worker. The entry matches the exact value (case-sensitive), in
every blocklist check and in [check_access()](#check_accessvalue).
Adding a value again sets its expiry to now plus the new TTL. A TTL of
`0` adds an entry that is already expired. Counts `auto_blocked`.

`ttl_secs` is a string of decimal digits (`"300"`); very large values
are accepted and simply never expire. `value` must be 1 to 256 bytes.

Return codes:

- `1`: added;
- `-1`: the list is full ([max_auto_entries](#max_auto_entries-integer));
- `-2`: missing parameter, a TTL that is not a number, or an empty or
  too long value.

```opensips
route {
    if ($rm == "REGISTER" && $ua =~ "friendly-scanner") {
        auto_block("$si", "300");
        sl_send_reply(403, "Forbidden");
        exit;
    }
}
```

#### auto_allow(value, ttl_secs)

Adds `value` to the temporary allowlist for `ttl_secs` seconds, for
every worker. It is seen by every allowlist check and by
[check_access()](#check_accessvalue) (where, under the default policy,
it overrides the blocklist). Parameters, return codes and limits as for
[auto_block()](#auto_blockvalue-ttl_secs). Counts `auto_allowed`.

```opensips
route {
    if ($rU == "trust-me" && $si == "127.0.0.1") {
        auto_allow("$hdr(X-Trusted-IP)", "3600");
        sl_send_reply(200, "OK");
        exit;
    }
}
```

#### access_stats()

Sets `$var(acl_stats)` to a JSON object with the module statistics
(the totals of all processes), for example
`{"checked":120,"allowed":100,"blocked":20,"reloads":1,"auto_blocked":3,"auto_allowed":0,"entries_blocklist":16,"entries_allowlist":1}`.

Return codes: `1` on success, `-2` if the variable cannot be set.

```opensips
route {
    if ($rU == "acl-stats") {
        access_stats();
        xlog("L_INFO", "ACL stats: $var(acl_stats)\n");
    }
}
```

#### access_entry_stats()

Sets `$var(acl_entry_stats)` to a JSON array of the 100 most hit list
entries, most hits first, from all workers:
`[{"entry":"198.51.100.7","count":8},...]`. Needs
[track_counters](#track_counters-string); without it the variable is
set to `{"error":"track_counters not enabled"}` (and the function still
returns `1`).

Return codes: `1` on success, `-2` if the variable cannot be set.

```opensips
route {
    if ($rU == "acl-top") {
        access_entry_stats();
        xlog("L_INFO", "ACL top entries: $var(acl_entry_stats)\n");
    }
}
```

#### access_prometheus()

Sets `$var(acl_prom)` to the module statistics in the Prometheus text
format, one `# TYPE` line and one sample per statistic, named
`rust_acl_<statistic>`. `entries_blocklist` and `entries_allowlist` are
gauges, the others counters:

```text
# TYPE rust_acl_checked counter
rust_acl_checked 120
...
# TYPE rust_acl_entries_blocklist gauge
rust_acl_entries_blocklist 16
```

Return codes: `1` on success, `-2` if the variable cannot be set.

```opensips
route {
    if ($rU == "acl-metrics") {
        access_prometheus();
        xlog("L_INFO", "$var(acl_prom)");
    }
}
```

#### acl_db_reload()

Re-reads the database lists, here and (before their next check) in
every other process. Counts `reloads`. Needs the `database` feature
and [db_url](#db_url-string). File lists are not touched.

Return codes:

- `1`: reloaded;
- `-1`: the module is built without the `database` feature, no
  [db_url](#db_url-string) is set, or the query failed (the previous
  database lists stay in use);
- `-2`: internal error.

```opensips
route {
    if ($rU == "acl-db-reload" && $si == "127.0.0.1") {
        acl_db_reload();
        sl_send_reply(200, "Reloaded");
        exit;
    }
}
```

### Exported MI Functions

The MI commands run in the MI process, which keeps its own copy of the
lists and follows reloads like a worker does.

#### blocklist_show

Lists the entries of the generic blocklist file and the live
[auto_block()](#auto_blockvalue-ttl_secs) entries. Typed files are not
listed. `type` is the configured [match_mode](#match_mode-string);
`hits` is present only with [track_counters](#track_counters-string);
`expires` is a Unix time in seconds.

Parameters: none.

```bash
opensips-cli -x mi blocklist_show
```

```json
{
    "entries": [
        { "pattern": "scanner.example.org", "type": "auto", "hits": 2 },
        { "pattern": "198.18.0.0/15", "type": "auto", "hits": 2 }
    ],
    "count": 2,
    "auto": [
        { "value": "203.0.113.9", "expires": 1797000000 }
    ]
}
```

#### allowlist_show

As [blocklist_show](#blocklist_show), for the generic allowlist file
and the live [auto_allow()](#auto_allowvalue-ttl_secs) entries.
`entries` is empty without [allowlist_file](#allowlist_file-string).

Parameters: none.

```bash
opensips-cli -x mi allowlist_show
```

#### blocklist_reload

As the [blocklist_reload()](#blocklist_reload) script function: re-reads
the blocklist files in every process. Returns the new total number of
entries (generic and typed files), or an error with the reason if a file
cannot be read.

Parameters: none.

```bash
opensips-cli -x mi blocklist_reload
```

```json
{ "status": "OK", "entries": 18 }
```

#### allowlist_reload

As [blocklist_reload](#blocklist_reload-1), for the allowlist files.

Parameters: none.

```bash
opensips-cli -x mi allowlist_reload
```

### Exported Statistics

Native OpenSIPS statistics, shared by all processes:

```bash
opensips-cli -x mi get_statistics rust_acl:
```

#### checked

Counter. Calls of the `check_blocklist*()` functions and
[check_access()](#check_accessvalue). The `check_allowlist*()`
functions are not counted. Can be reset.

#### allowed

Counter. Checks that let the value through: a `check_blocklist*()`
that found nothing, or a [check_access()](#check_accessvalue) that
returned `1`. Can be reset.

#### blocked

Counter. Checks that blocked the value: a `check_blocklist*()` match,
or a [check_access()](#check_accessvalue) that returned `-1`. Can be
reset.

#### reloads

Counter. Successful reloads started by
[blocklist_reload()](#blocklist_reload),
[allowlist_reload()](#allowlist_reload), their MI commands, and
[acl_db_reload()](#acl_db_reload); counted once per command, not per
process. Periodic database reloads are not counted. Can be reset.

#### auto_blocked

Counter. Successful [auto_block()](#auto_blockvalue-ttl_secs) calls.
Not reset by `reset_statistics`.

#### auto_allowed

Counter. Successful [auto_allow()](#auto_allowvalue-ttl_secs) calls.
Not reset by `reset_statistics`.

#### entries_blocklist

Gauge. Entries in the blocklist files (generic and typed together), as
counted at startup and after each blocklist reload. Temporary and
database entries are not included.

#### entries_allowlist

Gauge. Entries in the allowlist files (generic and typed together), as
counted at startup and after each allowlist reload.

### Exported Pseudo-Variables

The module defines no pseudo-variables of its own. Three functions set
script variables:

| Variable | Set by | Content |
|---|---|---|
| `$var(acl_stats)` | [access_stats()](#access_stats) | JSON object of the statistics |
| `$var(acl_entry_stats)` | [access_entry_stats()](#access_entry_stats) | JSON array of the most hit entries |
| `$var(acl_prom)` | [access_prometheus()](#access_prometheus) | Prometheus text |

### Example

Block known scanners by source and User-Agent, let a trusted network
through, and block a source for ten minutes after it is caught:

```opensips
loadmodule "rust_acl.so"

modparam("rust_acl", "blocklist_file", "/etc/opensips/acl/block.txt")
modparam("rust_acl", "blocklist_ua_file", "/etc/opensips/acl/block_ua.txt")
modparam("rust_acl", "allowlist_file", "/etc/opensips/acl/allow.txt")
modparam("rust_acl", "match_mode", "auto")
modparam("rust_acl", "track_counters", "1")

route {
    if (check_allowlist("$si")) {
        xlog("L_DBG", "trusted source $si\n");
    } else if (!check_blocklist_ua("$ua") || !check_access("$si")) {
        auto_block("$si", "600");
        sl_send_reply(403, "Forbidden");
        exit;
    }
    sl_send_reply(200, "OK");
}
```

with, for example, `/etc/opensips/acl/block.txt`:

```text
# scanners
198.18.0.0/15
scanner.example.org
*.example.net
```

`/etc/opensips/acl/block_ua.txt`:

```text
friendly-scanner*
/(?i)^sipvicious/
```

(a glob, and a case-insensitive regular expression) and
`/etc/opensips/acl/allow.txt`:

```text
192.0.2.0/24
```

### Limitations

- The file lists are held in every SIP worker and the MI process, so
  memory use grows with the number of processes times the size of the
  files.
- A reload reaches another process only when that process handles its
  next check or MI command; there is no push.
- [blocklist_show](#blocklist_show) / [allowlist_show](#allowlist_show)
  list the generic file only, not the typed files.
- Database lists: queried by each process on its own (no shared copy),
  synchronously, inside a SIP request when
  [db_reload_interval](#db_reload_interval-string) is due; used only by
  [check_access()](#check_accessvalue).

### Changes from earlier versions

- **One ACL for all workers.** [auto_block()](#auto_blockvalue-ttl_secs)
  and [auto_allow()](#auto_allowvalue-ttl_secs) entries used to apply
  only in the worker that added them; they are now in shared memory and
  apply in every worker.
- **Reloads reach every process.** The script and MI reloads used to
  reload only the calling process (for MI, only the MI process); now
  every process reloads before its next check.
  [acl_db_reload()](#acl_db_reload) likewise.
- **Module-wide numbers.** [access_stats()](#access_stats) and
  [access_prometheus()](#access_prometheus) used to report one worker;
  they now read the shared native statistics. Hit counters are shared,
  were limited to 8 entries and are now sized by the new
  [max_tracked_entries](#max_tracked_entries-integer); matches in typed
  files are now counted too.
- **New parameters:** [max_auto_entries](#max_auto_entries-integer)
  (4096) and [max_tracked_entries](#max_tracked_entries-integer) (1024).
- **New statistic:** [auto_allowed](#auto_allowed).
- **Statistics fixes:** `entries_blocklist` / `entries_allowlist` are
  set at startup (they used to stay 0 until a reload) and are set, not
  added to, by the MI reload. They count the typed files too.
- **MI:** [blocklist_show](#blocklist_show) and
  [allowlist_show](#allowlist_show) now include the live temporary
  entries (`auto`). A failing MI command returns an error instead of
  bringing the process down.
- **Events:** [publish_events](#publish_events-integer) used to have no
  effect; it now logs events, and every blocklist check (not only the
  generic one) logs `E_ACL_BLOCKED`. The parameter is an integer: write
  `1`, not `"1"`.
- **TTLs:** a very large `ttl_secs` used to crash the worker; it is
  now accepted. A TTL that is not a decimal number returns `-2`, and a
  full temporary list returns `-1`.
- [db_reload_interval](#db_reload_interval-string) used to be logged
  but never applied; it now reloads the database lists.
- **Reloads are all or nothing.** When one of a list's files could not
  be read, the files read before it used to be installed in the calling
  process (and only there); now none is, and every process keeps the
  same lists.
- **MySQL/MariaDB:** the database lists failed to load (the query used
  `$1` placeholders, which MySQL rejects); they now load.
  [db_table](#db_table-string) must be a plain table name.
- [track_counters](#track_counters-string) `" 1"` used to allocate the
  counter table without counting anything; spaces around `1` are now
  ignored everywhere.
- The `db_*` group and interval parameters are strings: write
  `"60"`, not `60` (an unquoted number is refused at startup).
