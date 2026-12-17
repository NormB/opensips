# rust_concurrent_calls

Per-account concurrent call limits for OpenSIPS, kept in shared memory so every worker enforces the same count.

## Admin Guide


### Overview


*rust_concurrent_calls* counts the calls in progress for each
account (usually the From username, but any string the script passes)
and refuses a new call when the account is at its limit. Limits come
from a CSV file ([limits_file](#limits_file-string)); accounts not in
the file get [default_limit](#default_limit-integer). A limit can be
changed at run time, for one account, with the
[concurrent_override](#concurrent_override) MI command or
[concurrent_set_limit()](#concurrent_set_limitaccount-limit).

An account with a limit of 0 cannot place any call.


#### Shared state and the worker model


All state lives in OpenSIPS shared memory, allocated in `mod_init`
before the workers fork: the live counters of each account, the limits
file, the run-time overrides, cooldown deadlines and the recent call
starts used for burst detection. Every SIP worker, timer process and
the MI process sees the same numbers, so a limit of 5 means 5 calls in
total, not 5 per worker.

Each check-and-take is a single locked step: two workers handling two
INVITEs of the same account at the same moment cannot both take the
last free slot. A release never drives a counter below zero. An account
with no call in progress, no running cooldown and no recent call
starts is removed from the table, so the table holds only accounts that
matter right now; its size is [max_accounts](#max_accounts-integer).


#### Automatic mode (default)


With [auto_track](#auto_track-integer) set to 1 (the default) and
`dialog.so` loaded, call one of the check functions
([check_concurrent()](#check_concurrentaccount),
[check_concurrent_inbound()](#check_concurrent_inboundaccount),
[check_concurrent_outbound()](#check_concurrent_outboundaccount))
on the initial INVITE. If the account is below its limit, the function
takes the call in the same step, creates the dialog if the script has
not done so yet, and the call is released when the dialog is
terminated, fails or expires (once, whichever comes first). There is
nothing to do on BYE, CANCEL or a negative reply. The call is recorded
under its Call-ID (see [max_calls](#max_calls-integer)), so a
[concurrent_dec()](#concurrent_decaccount-direction) on its BYE ends it
too, once: the dialog then finds nothing left to release.

On any other request (a re-INVITE, a BYE, an INVITE with a To tag),
or in a reply route, the check functions only compare the current count
with the limit and take nothing.

```opensips
loadmodule "rr.so"
loadmodule "sipmsgops.so"
loadmodule "dialog.so"

modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")

route {
    if (has_totag()) {
        if (loose_route())
            t_relay();
        exit;
    }
    if (is_method("INVITE")) {
        if (!check_concurrent("$fU")) {
            send_reply(486, "Busy Here");
            exit;
        }
        record_route();
    }
    t_relay();
}
```


#### Manual mode


With `auto_track` set to 0, or when `dialog.so` is not loaded (the
module then logs a warning and falls back), nothing is released
automatically. The script takes a call with
[concurrent_acquire()](#concurrent_acquireaccount-direction) (checks the limit)
or [concurrent_inc()](#concurrent_incaccount-direction) (does not), and must
release it with [concurrent_dec()](#concurrent_decaccount-direction) on every
way the call can end: a negative final reply, CANCEL, BYE and calls
that are never answered or never hung up. A missed release keeps the
slot taken until [concurrent_reset](#concurrent_reset). The manual
functions count the account total, or a direction given as their second
parameter (`inbound` or `outbound`; a direction also counts in the
total), which `check_concurrent_inbound()` /
`check_concurrent_outbound()` then compare with its limit.

Use `concurrent_acquire()` rather than `check_concurrent()` followed by
`concurrent_inc()`: between the two calls another worker can take the
last slot, and the limit is overshot.


### Dependencies


#### OpenSIPS Modules


- *dialog*: needed for automatic mode
  ([auto_track](#auto_track-integer)) and for
  [use_dialog_profiles](#use_dialog_profiles-integer). Without it the
  module works in manual mode only. Load order does not matter.
- *tm*: needed by *dialog*.


#### External Libraries or Applications


None.


### Exported Parameters


#### limits_file (string)


Path of the CSV file with the per-account limits. It is read once in
`mod_init` and again by [concurrent_reload()](#concurrent_reload) or a
restart. **It is required**: OpenSIPS does not start when it is not
set, cannot be read, or has more entries than
[max_accounts](#max_accounts-integer).

One entry per line, `account,limit`. With
[direction_aware](#direction_aware-integer) set, a line can also be
`account,inbound,outbound`; the total limit of such an account is then
the sum of the two. Blank lines and lines starting with `#` are
ignored; spaces around fields are trimmed. Lines that do not parse (a
missing or non-numeric limit, more than three fields, an empty account
or one longer than 128 bytes) are skipped and counted in a warning.
Account names cannot contain a comma; backslashes and UTF-8 are kept
as they are.

Default value is unset (must be set).

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
```

```text
# /etc/opensips/call_limits.csv
# account,limit
alice,5
bob,20
trunk-1,100
blocked_user,0
```


#### default_limit (integer)


The limit of every account that is not in the limits file and has no
override. With [direction_aware](#direction_aware-integer) it is also
the inbound and the outbound limit of such accounts. 0 blocks every
unlisted account. Negative values count as 0.

Default value is 10.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "default_limit", 5)
```


#### auto_track (integer)


1 enables automatic mode: the check functions take the call on an
initial INVITE and the module releases it when the dialog ends (see
[Automatic mode](#automatic-mode-default)). It needs `dialog.so`; when
that is not loaded the module logs a warning and works in manual mode.
0 selects manual mode.

Default value is 1.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
# manual mode: the script pairs concurrent_acquire() with concurrent_dec()
modparam("rust_concurrent_calls", "auto_track", 0)
```


#### use_dialog_profiles (integer)


When 1, every call the module takes is also added to the dialog
profile [profile_name](#profile_name-string), with the account as the
profile value, so other parts of the script (or `dlg_profile_*` MI
commands) can see the calls of an account through the *dialog* module.
The module does not read the profile itself: its own counters decide.

The profile must be declared in the *dialog* module's
`profiles_with_value`, and the INVITE must have a dialog (always true
in automatic mode; in manual mode call `create_dialog()` first). A
failure to set the profile is logged by *dialog* and does not change
the result of the module's function.

Default value is 0.

```opensips
loadmodule "dialog.so"
modparam("dialog", "profiles_with_value", "concurrent_calls")

modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "use_dialog_profiles", 1)
```


#### profile_name (string)


The dialog profile used by
[use_dialog_profiles](#use_dialog_profiles-integer).

Default value is `concurrent_calls`.

```opensips
loadmodule "dialog.so"
modparam("dialog", "profiles_with_value", "account_calls")

modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "use_dialog_profiles", 1)
modparam("rust_concurrent_calls", "profile_name", "account_calls")
```


#### direction_aware (integer)


When 1, the limits file may give separate inbound and outbound limits
(`account,inbound,outbound`; the total limit is their sum). When 0, a
three-field line uses its second field as the limit of every direction
and ignores the third.

The parameter only changes how the file is read.
[check_concurrent_inbound()](#check_concurrent_inboundaccount) and
[check_concurrent_outbound()](#check_concurrent_outboundaccount) work
either way; without direction-aware limits each direction just has the
same limit as the total.

Default value is 0.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "direction_aware", 1)
```

```text
# /etc/opensips/call_limits.csv
# account,inbound,outbound
alice,5,3
trunk-1,100,50
# a two-field line still works: same limit for every direction
bob,20
```


#### cooldown_secs (integer)


After a call of an account is blocked by its limit, every further call
of that account is refused for this many seconds, whatever its count,
so a client that retries at once does not hammer the check. The
cooldown starts on any blocked check, also one from a check function
that takes nothing. Blocks during a cooldown do not extend it. 0
disables it.

Default value is 0.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
# refuse an account for 30 s after it hits its limit
modparam("rust_concurrent_calls", "cooldown_secs", 30)
```


#### burst_threshold (integer)


[check_burst()](#check_burstaccount) reports a burst when the account
started at least this many calls within the last
[burst_window_secs](#burst_window_secs-integer). A call start is a call
taken by a check function in automatic mode, by
`concurrent_acquire()` or by `concurrent_inc()`. The module remembers
the last 16 starts of each account, so the highest threshold is 16; a
larger value stops OpenSIPS from starting. 0 disables burst detection.

Default value is 0.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "burst_threshold", 5)
```


#### burst_window_secs (integer)


The window, in seconds, in which
[burst_threshold](#burst_threshold-integer) call starts make a burst.
Values below 1 count as 1.

Default value is 10.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "burst_threshold", 5)
modparam("rust_concurrent_calls", "burst_window_secs", 2)
```


#### publish_events (integer)


When 1, the module logs a WARNING line when a call is blocked by its
limit and when `check_burst()` finds a burst, for log-based alerting:

```text
BLOCKED account=alice dir=Total count=5 limit=5
BURST account=alice threshold=5 window=2s
```

A call refused during a cooldown is logged as
`BLOCKED account=alice dir=Total cooldown`. Nothing is raised through
the event interface or sent anywhere else.

Default value is 0.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "publish_events", 1)
```


#### max_accounts (integer)


The capacity of each of the module's three shared-memory tables: the
accounts being tracked (with a call in progress, a cooldown or recent
call starts), the limits file entries and the run-time overrides. A
new account that finds the tracking table full is refused with an
error (-2), not let through; a limits file with more entries stops the
start (or fails a reload). Each unit costs about 600 bytes of shared
memory over the three tables (about 2.5 MB at the default). Must be
positive.

Default value is 4096.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "max_accounts", 50000)
```


#### max_calls (integer)


How many calls automatic mode can track at once, by Call-ID, in shared
memory: what lets a call be released once, whether its dialog ends it
or a [concurrent_dec()](#concurrent_decaccount-direction) on its BYE.
An initial INVITE that finds the table full is refused with an error
(-2) and takes nothing. Each call costs about 820 bytes of shared
memory (about 3.3 MB at the default). Must be positive.

Default value is 4096.

```opensips
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "max_calls", 20000)
```


### Exported Functions


Every function takes its string arguments with variables expanded
(`"$fU"`, `"$var(acct)"`), and can be used from REQUEST_ROUTE,
FAILURE_ROUTE and ONREPLY_ROUTE (not from timer, startup or event
routes). An account name longer than 128 bytes is an error. In all functions, -2 means an error (a parameter that
cannot be read, a full table, an account name too long, the module not
initialized); the reason is logged.


#### check_concurrent(account)


Compare the number of calls in progress of `account` with its limit.
The limit is, in order, the account's override, its limits file entry,
or [default_limit](#default_limit-integer).

In automatic mode, on an initial INVITE (no To tag), an allowed call is
also taken and released when its dialog ends; see
[Automatic mode](#automatic-mode-default). Call it once per INVITE:
each call of a check function takes another slot. Use it in the
request route: in a failure route the message is the original INVITE,
so it would take a second slot for the same call. Absorb INVITE
retransmissions before the check (for example with `t_check_trans()`)
so that a retransmission does not take a slot of its own.

In manual mode, or on any other message, it takes nothing.

Return codes:

- 1: below the limit (in automatic mode on an initial INVITE: the call
  is taken).
- -1: at or over the limit, or the account is in a cooldown.
- -2: error.

```opensips
loadmodule "sipmsgops.so"
loadmodule "dialog.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")

route {
    if (is_method("INVITE") && !has_totag()) {
        if (t_check_trans())
            exit;
        if (!check_concurrent("$fU")) {
            xlog("L_NOTICE", "$fU is at its call limit\n");
            send_reply(486, "Too Many Calls");
            exit;
        }
    }
    t_relay();
}
```


#### check_concurrent_inbound(account)


As [check_concurrent()](#check_concurrentaccount), against the
account's inbound count and inbound limit. In automatic mode the call
it takes counts as inbound and in the account's total. Typically used
with the called account (`$rU`) on calls to it. With a limits file
entry of `account,limit`, or no entry, the inbound limit is the same
number as the total limit.

In manual mode the inbound count is never increased, so this check
always sees 0 calls; see [Limitations](#limitations).

Return codes: 1 below the limit, -1 at or over it or in a cooldown, -2
error.

```opensips
loadmodule "sipmsgops.so"
loadmodule "dialog.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "direction_aware", 1)

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!check_concurrent_inbound("$rU")) {
            send_reply(486, "Too Many Inbound Calls");
            exit;
        }
    }
    t_relay();
}
```


#### check_concurrent_outbound(account)


As [check_concurrent_inbound()](#check_concurrent_inboundaccount), for
the outbound count and limit; typically used with the calling account
(`$fU`).

Return codes: 1 below the limit, -1 at or over it or in a cooldown, -2
error.

```opensips
loadmodule "sipmsgops.so"
loadmodule "dialog.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "direction_aware", 1)

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!check_concurrent_outbound("$fU")) {
            send_reply(486, "Too Many Outbound Calls");
            exit;
        }
    }
    t_relay();
}
```


#### concurrent_acquire(account, [direction])


Take a call for `account` if it is below its limit; the check and the
take are one step for all workers. This is the manual-mode way to take
a call: pair every success with one
[concurrent_dec()](#concurrent_decaccount-direction) for the same
direction.

In automatic mode on an initial INVITE it behaves like
`check_concurrent()` (or its inbound/outbound variant): the call is
released when the dialog ends.

Parameters:

- *account* (string).
- *direction* (string, optional) - `total` (the default), `inbound` /
  `in` or `outbound` / `out`, any case. Any other value is an error
  (-2).

Return codes:

- 1: the call is taken.
- -1: at or over the limit, or in a cooldown; nothing is taken.
- -2: error (also when the tracking table is full, or a bad
  direction); nothing is taken.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "auto_track", 0)

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!concurrent_acquire("$fU", "outbound")) {
            send_reply(486, "Too Many Calls");
            exit;
        }
        t_on_failure("call_failed");
        t_relay();
        exit;
    }
    if (is_method("BYE"))
        concurrent_dec("$fU", "outbound");
    t_relay();
}

failure_route[call_failed] {
    # the call was not answered: give the slot back
    concurrent_dec("$fU", "outbound");
}
```


#### concurrent_inc(account, [direction])


Take a call for `account` without looking at the limit (for calls that
must always pass, such as emergency calls, but should still count).
The call also counts as a call start for burst detection. Nothing
releases it automatically, in either mode: pair it with
[concurrent_dec()](#concurrent_decaccount-direction) for the same
direction. *direction* is as for
[concurrent_acquire()](#concurrent_acquireaccount-direction).

Return codes: 1 counted, -2 error (also when the tracking table is
full, or a bad direction).

```opensips
loadmodule "sipmsgops.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "auto_track", 0)

route {
    if (is_method("INVITE") && !has_totag() && $rU == "911")
        concurrent_inc("$fU");
    t_relay();
}
```


#### concurrent_dec(account, [direction])


Release one call of `account` from *direction* (as for
[concurrent_acquire()](#concurrent_acquireaccount-direction); a
direction also releases from the total). Releasing an account with no
call in progress changes nothing and is not an error, so a duplicated
release cannot push the count below zero.

When the message belongs to a call automatic mode took (its Call-ID is
recorded), that call is ended instead, whatever *account* and
*direction* say: every slot it took is released, once, and its dialog
will find nothing left to release. So a `concurrent_dec()` on BYE is
safe in either mode.

Return codes: 1 (also when there was nothing to release), -2 error
(also a bad direction).

```opensips
loadmodule "sipmsgops.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "auto_track", 0)

route {
    if (is_method("BYE"))
        concurrent_dec("$fU");
    t_relay();
}
```


#### concurrent_reload()


Re-read [limits_file](#limits_file-string) and replace the limits of
every worker at once (they share one table). Entries are updated in
place and dropped entries removed afterwards, so no account is briefly
without its limit. Calls in progress and run-time overrides are kept.

Return codes:

- 1: reloaded; the number of limits is logged.
- -1: the file cannot be read or has more entries than
  [max_accounts](#max_accounts-integer); the error is logged.
- -2: error.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")

route {
    # a provisioning job on this host asks for a reload after editing the file
    if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "reload-limits") {
        if (concurrent_reload())
            send_reply(200, "OK");
        else
            send_reply(500, "Reload Failed");
        exit;
    }
    t_relay();
}
```


#### concurrent_stats()


Log the module-wide statistics as one INFO line:

```text
checked=120 allowed=114 blocked=6 active=9 accounts=4
```

`accounts` is the number of accounts currently tracked. For values the
script can use, read the [statistics](#exported-statistics) (`$stat()`)
or call [concurrent_prometheus()](#concurrent_prometheus).

Return codes: 1, or -2 if the module is not initialized.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")

route {
    if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "call-stats") {
        concurrent_stats();
        send_reply(200, "OK");
        exit;
    }
    t_relay();
}
```


#### check_burst(account)


Whether `account` started at least
[burst_threshold](#burst_threshold-integer) calls within the last
[burst_window_secs](#burst_window_secs-integer). It does not record a
call start itself: call it after the call has been taken, or read it as
"the account has been busy recently". With burst detection disabled it
always returns 1.

Note the polarity: like the limit checks, **-1 means "do not let it
through"**.

Return codes:

- 1: no burst.
- -1: burst detected (and logged when
  [publish_events](#publish_events-integer) is set).
- -2: error.

```opensips
loadmodule "sipmsgops.so"
loadmodule "dialog.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")
modparam("rust_concurrent_calls", "burst_threshold", 5)
modparam("rust_concurrent_calls", "burst_window_secs", 2)

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!check_burst("$fU")) {
            send_reply(503, "Slow Down");
            exit;
        }
        if (!check_concurrent("$fU")) {
            send_reply(486, "Too Many Calls");
            exit;
        }
    }
    t_relay();
}
```


#### concurrent_status(account)


Set four script variables for `account`:

- `$var(concurrent_count)`: calls in progress (total).
- `$var(concurrent_limit)`: the total limit that applies (override,
  file entry or default).
- `$var(concurrent_inbound)`: inbound calls in progress.
- `$var(concurrent_outbound)`: outbound calls in progress.

The check functions do not set these; call this one when the script
needs the numbers, for example for a log line or a reply reason.

Return codes: 1, or -2 on error (including a variable that cannot be
set).

```opensips
loadmodule "sipmsgops.so"
loadmodule "dialog.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!check_concurrent("$fU")) {
            concurrent_status("$fU");
            xlog("L_NOTICE", "$fU refused: $var(concurrent_count)/$var(concurrent_limit) calls\n");
            send_reply(486, "Too Many Calls");
            exit;
        }
    }
    t_relay();
}
```


#### concurrent_set_limit(account, limit)


Set a run-time override for `account`: `limit` (a non-negative integer,
as a string or variable) replaces the account's limits file entry and
the default, for every direction and in every worker. Overrides survive
[concurrent_reload()](#concurrent_reload) and last until OpenSIPS
restarts or the override is cleared with
[concurrent_override](#concurrent_override) `clear`. The script has no
way to clear one.

Return codes: 1 set; -2 `limit` is not a non-negative integer, the
override table is full, or another error.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")

route {
    # a provisioning system on this host sets limits with an OPTIONS request
    if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "set-limit") {
        if (concurrent_set_limit("$hdr(X-Account)", "$hdr(X-Limit)"))
            send_reply(200, "OK");
        else
            send_reply(400, "Bad Limit");
        exit;
    }
    t_relay();
}
```


#### concurrent_prometheus()


Put the module's statistics in Prometheus text format into
`$var(concurrent_prom)`, for an HTTP handler that serves them:

```text
# HELP opensips_concurrent_checked Calls checked against their limit
# TYPE opensips_concurrent_checked counter
opensips_concurrent_checked 120
# HELP opensips_concurrent_allowed Calls allowed
# TYPE opensips_concurrent_allowed counter
opensips_concurrent_allowed 114
# HELP opensips_concurrent_blocked Calls blocked by a limit or a cooldown
# TYPE opensips_concurrent_blocked counter
opensips_concurrent_blocked 6
# HELP opensips_concurrent_active Calls in progress
# TYPE opensips_concurrent_active gauge
opensips_concurrent_active 9
# HELP opensips_concurrent_accounts Accounts being tracked
# TYPE opensips_concurrent_accounts gauge
opensips_concurrent_accounts 4
```

The values are module-wide, the same in every process.

Return codes: 1, or -2 on error.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_concurrent_calls", "limits_file", "/etc/opensips/call_limits.csv")

route {
    if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "metrics") {
        if (concurrent_prometheus())
            xlog("L_INFO", "$var(concurrent_prom)");
        send_reply(200, "OK");
        exit;
    }
    t_relay();
}
```


### Exported MI Functions


The MI commands work on the same shared state as the script, so a
change made over MI applies in every SIP worker at once.


#### concurrent_show


List the accounts being tracked (with a call in progress, a cooldown or
recent call starts), with their counts, the total limit that applies,
the override if one is set, and the end of a running cooldown (Unix
time). Accounts with a limit but no current activity are not listed.

Parameters: none.

```bash
opensips-cli -x mi concurrent_show
```

```json
{
    "accounts": [
        {
            "account": "alice",
            "count": 2,
            "inbound": 0,
            "outbound": 0,
            "limit": 5
        },
        {
            "account": "bob",
            "count": 3,
            "inbound": 1,
            "outbound": 2,
            "limit": 3,
            "override": 3,
            "cooldown_until": 1797523260
        }
    ]
}
```


#### concurrent_override


Set or clear the run-time limit of an account, as
[concurrent_set_limit()](#concurrent_set_limitaccount-limit) does from
the script. Calls already in progress are not cut when the new limit is
lower; new calls are refused until the count drops below it.

Parameters:

- `account`: the account.
- `limit`: a non-negative integer (number or string), or `clear` to
  remove the override and go back to the limits file or the default.

Errors: 400 for a missing parameter, a bad limit or an account name
longer than 128 bytes; 500 when the override table
([max_accounts](#max_accounts-integer)) is full.

```bash
opensips-cli -x mi concurrent_override alice 20
opensips-cli -x mi concurrent_override alice clear
```

```json
"OK"
```


#### concurrent_reset


Forget every call count, cooldown and recent call start, and set the
`concurrent_active` statistic to 0. Limits and overrides are kept. Use
it to recover from slots leaked by a manual-mode script. Calls in
progress are forgotten too: when automatic mode's calls from before the
reset end, they release nothing, so they cannot free the slots of calls
taken after it. (A manual `concurrent_dec()` cannot tell old calls from
new ones; see [Limitations](#limitations).)

Parameters: none.

```bash
opensips-cli -x mi concurrent_reset
```

```json
"OK"
```


### Exported Statistics


Native OpenSIPS statistics, shared by all processes. Read them with
`opensips-cli -x mi get_statistics rust_concurrent_calls:` (or one by
name, e.g. `rust_concurrent_calls:concurrent_blocked`), with `$stat()`
in the script, or through
[concurrent_prometheus()](#concurrent_prometheus).


#### concurrent_checked


Counter: calls of the check functions and of `concurrent_acquire()`.


#### concurrent_allowed


Counter: checks that found the account below its limit.


#### concurrent_blocked


Counter: checks refused by a limit or a cooldown (including checks on a
full tracking table).


#### concurrent_active


Gauge: calls in progress, over all accounts: increased for every call
taken (automatic mode, `concurrent_acquire()`, `concurrent_inc()`),
decreased when one is released. It cannot be reset with
`reset_statistics`; [concurrent_reset](#concurrent_reset) sets it to 0.


### Exported Pseudo-Variables


The module has no pseudo-variables of its own. It sets these script
variables:

- `$var(concurrent_count)`, `$var(concurrent_limit)`,
  `$var(concurrent_inbound)`, `$var(concurrent_outbound)`: by
  [concurrent_status()](#concurrent_statusaccount).
- `$var(concurrent_prom)`: by
  [concurrent_prometheus()](#concurrent_prometheus).


### Limitations


- Manual mode after [concurrent_reset](#concurrent_reset): a
  `concurrent_dec()` for a call taken before the reset releases a slot
  of a call taken after it (only automatic mode knows which call is
  which).
- Counting is per account string: `alice` and `Alice` are two accounts.
  Accounts longer than 128 bytes are refused.
- All workers take one lock per table for each check; the critical
  section is a hash lookup, but it is a single point of serialization.
- State lives in shared memory and is lost on restart; calls in
  progress at that moment are not counted afterwards.


### Changes from earlier versions


- **Resets are safe with calls up.** The calls automatic mode took
  before a `concurrent_reset` used to release slots of later calls when
  they ended, letting an account go over its limit; they now release
  nothing.
- **`concurrent_dec()` on a tracked call** used to release it a second
  time when its dialog ended; it now ends the call once. New parameter
  [max_calls](#max_calls-integer).
- **Directions in manual mode:** `concurrent_acquire()`,
  `concurrent_inc()` and `concurrent_dec()` take an optional direction.
- **`publish_events`** now also logs calls refused during a cooldown.
- **Counting is global.** Limits, counters and overrides used to be
  per worker (a limit of 5 with 8 workers allowed up to 40 calls, and
  `concurrent_reload()` reloaded only the worker that ran it). All of it
  is now in shared memory, the same for every process and MI.
- **Automatic mode works.** Before, `auto_track` was not read and
  nothing was counted automatically. Now the check functions take the
  call on an initial INVITE and the dialog releases it.
- **Removed parameter `account_var`.** The account is the argument of
  the check function that took the call; remove the `modparam` line.
- **New parameter `max_accounts`.** The old shared map stopped at 512
  accounts and then refused every new one, because it never freed a
  slot. Idle accounts now give their slot back.
- **`check_concurrent()` + `concurrent_inc()` overshoots.** Use
  `concurrent_acquire()` in manual mode (or automatic mode).
- **`check_concurrent*()` does not set `$var(concurrent_count)` /
  `$var(concurrent_limit)`**, as the old manual claimed; call
  `concurrent_status()`, which now sets those and
  `$var(concurrent_inbound)` / `$var(concurrent_outbound)` (it used to
  only log). `$var(concurrent_status)`, `$var(concurrent_stats)` and
  `$var(burst_delta)` are not set by anything.
- **`concurrent_prometheus()`** now fills `$var(concurrent_prom)`; it
  used to do nothing.
- **`check_burst()`** returns -1 on a burst and 1 otherwise (the old
  manual had it the other way round). It now counts call starts within
  the window, up to a threshold of 16, instead of comparing counter
  snapshots, and does not record a start itself.
- **`concurrent_reload()`** returns -1 on failure (the old manual said
  -2) and keeps run-time overrides.
- **`publish_events`** only logs WARNING lines; no events are raised
  (the old manual described `E_CONCURRENT_*` events and NATS
  publishing, which were never sent).
- **MI:** `concurrent_show` lists each account's limit and override;
  `concurrent_override` accepts `clear`; `concurrent_reset` clears the
  shared counts.
- **Statistics:** only `concurrent_checked`, `concurrent_allowed`,
  `concurrent_blocked` and `concurrent_active` exist (the names did not
  change). The `incremented`, `decremented`, `accounts`, `reloads`,
  `auto_tracked`, `burst_detected` and `cooldown_blocked` statistics of
  the old manual were never exported.
- **`use_dialog_profiles`** only adds calls to the profile; counting
  always uses the module's own shared counters.
