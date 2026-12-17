# rust_sst

SIP Session Timers (RFC 4028) for OpenSIPS, written in Rust: Session-Expires
and Min-SE negotiation, refresh tracking and dialog lifetimes on top of the
dialog module.

## Admin Guide

### Overview

A SIP dialog has no built-in keepalive. If an endpoint crashes or loses its
network without sending a BYE, the proxy (and any billing or call-limit logic
tied to the dialog) keeps the call alive until some unrelated timeout fires.
Session timers ([RFC 4028](https://www.rfc-editor.org/rfc/rfc4028)) fix this:
the endpoints agree on a session interval and one of them, the *refresher*,
sends a re-INVITE or UPDATE before it runs out. A session that is not
refreshed in time is considered dead.

*rust_sst* lets the proxy take part in that negotiation and enforce its
result. It follows the logic of the C `sst` module (the negotiation code is a
branch-by-branch port of `modules/sst/sst_handlers.c`), and adds per-account
policies, Min-SE learned from 422 replies, and statistics and status views
that cover every worker.

#### How it works

With `dialog.so` loaded, the module registers a dialog-creation callback.
Every dialog the script creates for an initial INVITE (`create_dialog()`) is
handled automatically; no other script call is needed:

1. **Initial INVITE.** The module picks the local interval and Min-SE: the
   policy of the caller (`$fU`) from [policies_file](#policies_file-string) if
   there is one, otherwise [default_interval](#default_interval-integer) and
   [default_min_se](#default_min_se-integer). With
   [adaptive_min_se](#adaptive_min_se-integer) on, the Min-SE is raised to the
   value learned for the destination host. Then:
   - If the UAC sent no Session-Expires, the proxy asks for timers itself: it
     appends `Session-Expires: <interval>` (with `;refresher=` only when
     [force_refresher](#force_refresher-string) is set), and replaces a
     Min-SE below the local minimum.
   - If the UAC asked for an interval at or above the local Min-SE, it is
     kept unchanged.
   - If the UAC asked for an interval below the local Min-SE and does *not*
     list `timer` in Supported (so it could not handle a 422), the proxy
     raises Min-SE on its behalf by replacing the Min-SE header.
   - If the UAC asked for too small an interval and *does* support timers,
     the module changes nothing: rejecting with 422 is left to the script,
     with [sst_check()](#sst_checkinterval-min_se).

   The dialog lifetime is set to the session interval.
2. **2xx to the INVITE (or to a re-INVITE/UPDATE).**
   - If the reply carries Session-Expires, the module records the interval
     and refresher.
   - If it does not, but the UAC supports timers, the module adds
     `Session-Expires: <interval>;refresher=uac` and `Require: timer` to the
     reply, so the UAC refreshes.
   - If neither side supports timers, the dialog lifetime falls back to the
     dialog module's `default_timeout` (12 hours if that cannot be read).
   The dialog lifetime is set to the result.
3. **422 reply.** Its Min-SE raises the dialog's interval and, with
   [adaptive_min_se](#adaptive_min_se-integer), is remembered for the
   destination host, so the next INVITE there asks for enough at once. The
   422 itself is relayed to the UAC unchanged; the proxy does not retry.
4. **re-INVITE or UPDATE within the dialog.** Counts as a refresh: the
   refresh time and counter are updated and the dialog lifetime is set again
   to the (possibly renegotiated) interval. ACK and PRACK also set the
   lifetime again, because the dialog module resets it on them.
5. **End of the dialog.** The session is removed. If the dialog ended
   because its lifetime ran out (nobody refreshed), the
   [expired](#expired) statistic is incremented and a NOTICE is logged.

The module only sets the dialog lifetime: what happens when it runs out is
the dialog module's behavior. Create the dialog with the `B` flag
(`create_dialog("B")`) if the proxy should send BYE to both sides of an
expired session.

Header changes go through OpenSIPS lumps (a small C shim, as in the `sst`
module), so they combine with other header edits of the script.

#### Shared state across workers

All session state lives in OpenSIPS shared memory, allocated in `mod_init`
before the workers fork:

- one session per dialog (capacity [max_dialogs](#max_dialogs-integer)),
- the account policies (capacity [max_policies](#max_policies-integer)),
- the Min-SE learned per destination host (1024 hosts).

So the INVITE, its replies and every refresh of a dialog may be handled by
different workers and still update one session;
[sst_status()](#sst_status), [sst_stats()](#sst_stats) and the
[sst_show](#sst_show) MI command see every dialog of every worker; a policy
reload or a learned Min-SE applies to all workers at once. Each table has one
cross-process lock, held only for the lookup and update of one entry.

#### Script mode

Without `dialog.so` the module logs a warning at startup and only the script
functions work. [sst_check()](#sst_checkinterval-min_se) validates the
Session-Expires of an INVITE (so the script can answer 422), and
[sst_update()](#sst_updateinterval-min_se-refresher) computes header values
the script can add to a reply itself. `sst_check()` is useful with
`dialog.so` too, since the automatic mode never sends a 422.

### Dependencies

#### OpenSIPS Modules

- *dialog*: needed for automatic session timers (load it before
  `rust_sst.so`). Without it only the script functions work.
- *rr*: dialogs need record-routing, so in-dialog refreshes pass through
  the proxy.

The examples also use *sipmsgops* (`has_totag()`, `append_hf()`) and
*signaling* (`send_reply()`).

#### External Libraries or Applications

None at run time. Building needs a Rust toolchain (`cargo`); see
`modules-contrib/rust/README.md`.

### Exported Parameters

#### default_interval (integer)

The session interval, in seconds, the proxy asks for when the UAC asks for
none, and the local interval used in negotiation when the caller has no
policy. A value of 0 or less means 1800. It is raised to the effective
[default_min_se](#default_min_se-integer) if smaller.

Default value is 1800 (30 minutes).

```opensips
modparam("rust_sst", "default_interval", 3600)
```

#### default_min_se (integer)

The smallest session interval, in seconds, the proxy accepts (its Min-SE)
when the caller has no policy. Values below the RFC 4028 minimum of 90 are
raised to 90, with a warning at startup.

Default value is 90.

```opensips
modparam("rust_sst", "default_min_se", 120)
```

#### default_refresher (string)

`uac` or `uas` (any case). Used when neither the request nor the caller's
policy names a refresher: it is the refresher reported in
`$var(sst_refresher)` by [sst_check()](#sst_checkinterval-min_se), the one
[sst_update()](#sst_updateinterval-min_se-refresher) falls back to, and the
one recorded for a dialog (shown by [sst_show](#sst_show)). It is *not*
written into headers the module adds; use
[force_refresher](#force_refresher-string) for that. Any other non-empty value
stops OpenSIPS at startup.

Default value is empty (the script functions then use `uas`).

```opensips
modparam("rust_sst", "default_refresher", "uac")
```

#### policies_file (string)

Path of a file with per-account timer policies. The account is the From
user (`$fU`) of the initial INVITE. A policy replaces
[default_interval](#default_interval-integer),
[default_min_se](#default_min_se-integer) and
[default_refresher](#default_refresher-string) for that caller, both in the
automatic mode and in [sst_check()](#sst_checkinterval-min_se).

One policy per line, `account,interval,min_se,refresher`; blanks around
fields are ignored, `#` starts a comment line and blank lines are skipped.
`interval` must be a positive number, `min_se` a number; both are raised to
90 if smaller. `refresher` is `uac`, `uas` or empty. Accounts are at most 128
bytes. Invalid lines are skipped with a warning that says how many.

```text
# account,interval,min_se,refresher
alice,1800,90,uac
bob,3600,120,uas
trunk1,900,90,
```

The file is read at startup; a file that cannot be read, or that has more
accounts than [max_policies](#max_policies-integer), stops OpenSIPS. Reload
it at run time with [sst_reload()](#sst_reload).

Default value is empty (no policies).

```opensips
modparam("rust_sst", "policies_file", "/etc/opensips/sst_policies.csv")
```

#### adaptive_min_se (integer)

Set to 1 to learn Min-SE from 422 replies. When a 422 with a Min-SE comes
back on a dialog, the module remembers the value for the dialog's destination
host (the host of `$du`, or of `$ru` when `$du` is empty, at INVITE time,
lowercased). Later INVITEs to that host start with at least that Min-SE, and
so ask for an interval the host accepts, instead of collecting another 422.
Only the highest value per host is kept, in shared memory, for up to 1024
hosts; it is never lowered or forgotten until restart.

Default value is 0 (off).

```opensips
modparam("rust_sst", "adaptive_min_se", 1)
```

#### force_refresher (string)

`uac` or `uas` (any case). When set, every Session-Expires header the module
adds carries `;refresher=` with this value, and it is recorded as the
dialog's refresher whatever the endpoints said. Use it when one side
advertises timer support but does not refresh. Any other non-empty value
stops OpenSIPS at startup.

Default value is empty (normal negotiation).

```opensips
modparam("rust_sst", "force_refresher", "uac")
```

#### publish_events (integer)

Set to 1 to log an `E_SST_EXPIRED` event, at NOTICE level, when a session
expires without a refresh, for log-based alerting:

```text
EVENT E_SST_EXPIRED {"call_id":"a84b4c76e66710","interval":1800,"since_last_refresh":1801}
```

The plain `session "..." expired` NOTICE is logged whether this is on or not.

Default value is 0 (off).

```opensips
modparam("rust_sst", "publish_events", 1)
```

#### max_dialogs (integer)

How many dialogs can have a session timer at once (the size of the shared
session table). A dialog created while the table is full gets no session
timer: the module logs an error naming the Call-ID and leaves the dialog
alone. Each entry takes a few hundred bytes of shared memory. Must be
positive.

Default value is 4096.

```opensips
modparam("rust_sst", "max_dialogs", 20000)
```

#### max_policies (integer)

How many accounts [policies_file](#policies_file-string) may hold. Must be
positive.

Default value is 4096.

```opensips
modparam("rust_sst", "max_policies", 10000)
```

### Exported Functions

All functions can be used in REQUEST_ROUTE, FAILURE_ROUTE and ONREPLY_ROUTE.
Numeric arguments are strings (they may contain variables); a value that is
not a positive number counts as 0.

#### sst_check(interval, min_se)

Checks whether the session interval of an initial INVITE is acceptable, so
the script can reject it with `422 Session Interval Too Small`. The automatic
mode never sends a 422 itself; this is how a proxy enforces its Min-SE on a
UAC that supports timers.

Parameters:

- *interval* (string): the interval to check; `0` uses the INVITE's
  Session-Expires.
- *min_se* (string): the proxy's minimum; `0` uses the caller's policy, or
  [default_min_se](#default_min_se-integer). A value below 90 (the
  RFC 4028 minimum) is raised to 90.

The effective minimum is the larger of *min_se* and the INVITE's own Min-SE.
The interval is acceptable if it is at least that minimum, or if there is
none (no Session-Expires).

Sets:

- `$var(sst_interval)`: the accepted interval; when the INVITE asked for
  none, twice *min_se* (at least the effective minimum); 0 when rejected.
- `$var(sst_min_se)`: the effective minimum, the value for the Min-SE
  header of a 422.
- `$var(sst_refresher)`: the refresher from the Session-Expires header,
  else the caller's policy, else
  [default_refresher](#default_refresher-string), else `uas`.

Return codes:

- *1*: acceptable.
- *-1*: too small; reply 422 with `Min-SE: $var(sst_min_se)`.

Increments [checked](#checked) and [accepted](#accepted) or
[rejected](#rejected).

```opensips
loadmodule "rr.so"
loadmodule "sipmsgops.so"
loadmodule "dialog.so"
loadmodule "rust_sst.so"

route {
	if (has_totag()) {
		if (loose_route())
			t_relay();
		exit;
	}
	if (is_method("INVITE")) {
		if (!sst_check("0", "0")) {
			append_to_reply("Min-SE: $var(sst_min_se)\r\n");
			send_reply(422, "Session Interval Too Small");
			exit;
		}
		xlog("L_DBG", "SST ok: interval=$var(sst_interval) refresher=$var(sst_refresher)\n");
		record_route();
		create_dialog("B");
	}
	t_relay();
}
```

#### sst_update(interval, min_se, refresher)

Computes Session-Expires and Min-SE header values, for a script that adds
the headers itself (typically without `dialog.so`). It does not change the
message.

Parameters:

- *interval* (string): the session interval; `0` uses
  [default_interval](#default_interval-integer). It is raised to the
  resulting Min-SE if smaller.
- *min_se* (string): the Min-SE; `0` uses
  [default_min_se](#default_min_se-integer). A value below 90 is raised
  to 90.
- *refresher* (string): `uac` or `uas`; anything else uses
  [default_refresher](#default_refresher-string), else `uas`.

Sets `$var(sst_session_expires)` (for example `1800;refresher=uas`) and
`$var(sst_min_se)`.

Return codes:

- *1*: always.

```opensips
loadmodule "sipmsgops.so"
loadmodule "rust_sst.so"

route {
	if (is_method("INVITE") && !has_totag())
		t_on_reply("sst_reply");
	t_relay();
}

onreply_route[sst_reply] {
	if ($rs == 200 && is_method("INVITE")) {
		sst_update("0", "0", "uas");
		append_hf("Session-Expires: $var(sst_session_expires)\r\n");
		append_hf("Min-SE: $var(sst_min_se)\r\n");
	}
}
```

#### sst_status()

Lists the session of every dialog (from all workers) as a JSON array in
`$var(sst_status)`. Each element has `call_id`, `interval`, `refresher`
(empty if unknown), `time_remaining` (seconds until the session expires
without a refresh, 0 when overdue) and `refresh_count`.

```json
[{"call_id":"a84b4c76e66710","interval":1800,"refresher":"uac","time_remaining":1712,"refresh_count":1}]
```

Return codes:

- *1*: success.
- *-2*: `$var(sst_status)` could not be set.

```opensips
loadmodule "sipmsgops.so"
loadmodule "rust_sst.so"

route {
	if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "sst-status") {
		sst_status();
		xlog("L_INFO", "sessions: $var(sst_status)\n");
		send_reply(200, "OK");
		exit;
	}
}
```

#### sst_stats()

Puts the module's [statistics](#exported-statistics) into `$var(sst_stats)`
as a JSON object. They are the shared OpenSIPS statistics, so the values are
those of the whole module, not of the calling worker.

```json
{"checked":4,"accepted":3,"rejected":1,"active":2,"expired":0,"refreshes":5,"headers_inserted":7}
```

Return codes:

- *1*: success.
- *-2*: `$var(sst_stats)` could not be set.

```opensips
loadmodule "sipmsgops.so"
loadmodule "rust_sst.so"

route {
	if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "sst-stats") {
		sst_stats();
		xlog("L_INFO", "sst: $var(sst_stats)\n");
		send_reply(200, "OK");
		exit;
	}
}
```

#### sst_reload()

Reads [policies_file](#policies_file-string) again and replaces the
policies for every worker. Accounts no longer in the file are removed. On
success `$var(sst_reload_count)` is the number of policies loaded. Dialogs
already running keep the values they started with.

The reload writes the new policies one account at a time, so a call
starting during the reload may see some accounts already updated and others
not yet. If the file has more accounts than
[max_policies](#max_policies-integer) the reload fails part way, with the
accounts written so far updated and the old policies kept for the rest.

Return codes:

- *1*: reloaded.
- *-1*: no `policies_file` is set, the file cannot be read, or it has too
  many accounts (logged).

There is no MI command for this; call it from a route that only trusted
sources can reach, as below.

```opensips
loadmodule "sipmsgops.so"
loadmodule "rust_sst.so"

route {
	if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "sst-reload") {
		if (sst_reload()) {
			xlog("L_INFO", "SST policies reloaded: $var(sst_reload_count)\n");
			send_reply(200, "OK");
		} else {
			send_reply(500, "Reload Failed");
		}
		exit;
	}
}
```

#### sst_prometheus()

Puts the module's statistics into `$var(sst_prom)` in Prometheus text
format: metrics `opensips_sst_<statistic>`, with `active` typed as a gauge
and the others as counters. Values are module-wide.

```text
# TYPE opensips_sst_checked counter
opensips_sst_checked 4
...
# TYPE opensips_sst_active gauge
opensips_sst_active 2
...
```

Return codes:

- *1*: success.
- *-2*: `$var(sst_prom)` could not be set.

```opensips
loadmodule "sipmsgops.so"
loadmodule "rust_sst.so"

route {
	if (is_method("OPTIONS") && $si == "127.0.0.1" && $rU == "sst-metrics") {
		sst_prometheus();
		xlog("L_INFO", "$var(sst_prom)");
		send_reply(200, "OK");
		exit;
	}
}
```

The same statistics are also available to the OpenSIPS `prometheus` module
like those of any other module.

### Exported MI Functions

#### sst_show

Shows the session of every dialog, from all workers. No parameters.

Per dialog:

- `callid`: the Call-ID (first 128 bytes).
- `se_interval`: the session interval, in seconds.
- `min_se`: the local Min-SE used for the dialog.
- `refresher`: `uac`, `uas`, or empty if unknown.
- `requester`: who asked for timers: `uac`, `proxy` (the module added
  Session-Expires) or `none`.
- `supported`: who supports timers: `uac`, `uas` or `none`.
- `refreshes`: re-INVITEs and UPDATEs seen.
- `created_unix`, `last_refresh_unix`: UNIX times.
- `expires_unix`: `last_refresh_unix + se_interval`.
- `remaining`: seconds until `expires_unix`, 0 when overdue.
- `expired`: true when `remaining` is 0.

`count` is the number of dialogs.

```bash
opensips-cli -x mi sst_show
```

```json
{
    "dialogs": [
        {
            "callid": "a84b4c76e66710",
            "se_interval": 1800,
            "min_se": 90,
            "refresher": "uac",
            "requester": "uac",
            "supported": "uac",
            "refreshes": 1,
            "created_unix": 1765980000,
            "last_refresh_unix": 1765980900,
            "expires_unix": 1765982700,
            "remaining": 1712,
            "expired": false
        }
    ],
    "count": 1
}
```

### Exported Statistics

Native OpenSIPS statistics in the `rust_sst` group, kept in shared memory
and so module-wide:

```bash
opensips-cli -x mi get_statistics rust_sst:
```

#### checked

Counter: calls to [sst_check()](#sst_checkinterval-min_se).

#### accepted

Counter: [sst_check()](#sst_checkinterval-min_se) calls that returned 1.

#### rejected

Counter: [sst_check()](#sst_checkinterval-min_se) calls that returned -1.

#### active

Gauge: dialogs with a session timer now. Not reset by `reset_statistics`.

#### expired

Counter: sessions whose dialog expired because nobody refreshed them.

#### refreshes

Counter: re-INVITEs and UPDATEs seen within tracked dialogs.

#### headers_inserted

Counter: header changes the module made: Session-Expires and Min-SE headers
added, and `timer` added to Require (not counted when Require already
had it).

### Exported Pseudo-Variables

The module exports no pseudo-variables of its own; its functions set these
script variables:

| Variable | Set by |
|---|---|
| `$var(sst_interval)` | [sst_check()](#sst_checkinterval-min_se) |
| `$var(sst_min_se)` | [sst_check()](#sst_checkinterval-min_se), [sst_update()](#sst_updateinterval-min_se-refresher) |
| `$var(sst_refresher)` | [sst_check()](#sst_checkinterval-min_se) |
| `$var(sst_session_expires)` | [sst_update()](#sst_updateinterval-min_se-refresher) |
| `$var(sst_status)` | [sst_status()](#sst_status) |
| `$var(sst_stats)` | [sst_stats()](#sst_stats) |
| `$var(sst_prom)` | [sst_prometheus()](#sst_prometheus) |
| `$var(sst_reload_count)` | [sst_reload()](#sst_reload) |

### Limitations

- Sessions are kept in memory only. After a restart, dialogs restored by
  the dialog module (from a database or a cluster peer) have no session:
  they keep the lifetime they had, but refreshes are no longer tracked or
  extended. Sessions are not shared between OpenSIPS instances.
- A re-INVITE or UPDATE counts as a refresh when the request passes the
  proxy, whatever its final reply.
- As in the `sst` module, when a 2xx carries Session-Expires and the local
  interval is larger than the reply's Min-SE, the dialog lifetime becomes
  the local interval rather than the reply's Session-Expires. If endpoints
  negotiate an interval much longer than
  [default_interval](#default_interval-integer) (or the caller's policy),
  the dialog can expire before their first refresh; keep the local interval
  at least as large as the intervals you accept.
- Learned Min-SE values are never lowered and are capped at 1024 hosts;
  hosts beyond that are not learned. Host names longer than 128 bytes are
  not learned.
- There is no MI command to reload the policies; use
  [sst_reload()](#sst_reload) from a route.

### Changes from earlier versions

For users of earlier `rust_sst` builds:

- **Session timers work again.** For a period the module only tracked
  dialogs: it added no headers and set no dialog lifetime, and
  `sst_update()`, `sst_status()`, `sst_stats()`, `sst_reload()` and
  `sst_prometheus()` did nothing. They are all functional now.
- **Parameters back:** [policies_file](#policies_file-string),
  [adaptive_min_se](#adaptive_min_se-integer) and
  [force_refresher](#force_refresher-string) (they had been removed, so a
  configuration setting them failed to start).
- **New parameters:** [max_dialogs](#max_dialogs-integer) and
  [max_policies](#max_policies-integer).
- **Shared state:** sessions, policies and learned Min-SE values used to be
  per worker, so a reply or refresh handled by another worker than the
  INVITE found no session, and `sst_status()`/`sst_stats()` showed one
  worker's view. Everything is now in shared memory and module-wide;
  `adaptive_min_se` learning is shared too.
- **Statistics:** the exported statistics are `checked`, `accepted`,
  `rejected`, `active`, `expired`, plus the new `refreshes` and
  `headers_inserted`. The names in the old documentation
  (`sessions_active`, `sessions_expired`, `422_sent`, `stale_sessions`,
  `sessions_uac_refresher`, `sessions_uas_refresher`) were never exported;
  use `active` and `expired` in their place.
- **Return codes:** `sst_status()`, `sst_stats()` and `sst_prometheus()`
  return -2 when their result variable cannot be set (previously always 1).
- **Startup checks:** an invalid `default_refresher` or `force_refresher`,
  a non-positive `max_dialogs`/`max_policies`, or an unreadable
  `policies_file` stop OpenSIPS at startup (previously an unknown
  `default_refresher` silently meant `uas`).
- **Events:** only `E_SST_EXPIRED` is logged; the `E_SST_STALE` event and
  publishing to NATS, mentioned in the old documentation, do not exist.
- **`sst_check()` / `sst_update()`** raise an explicit *min_se* below 90
  to 90; it used to be taken as given, so `sst_check("60", "50")`
  accepted an interval RFC 4028 forbids.
- **`headers_inserted`** no longer counts a `timer` the reply's Require
  already had.
- The old DocBook documentation in `doc/` is superseded by this file.
