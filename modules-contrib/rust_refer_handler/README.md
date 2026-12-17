# rust_refer_handler

Tracks SIP call transfers (REFER and the NOTIFYs that report on them, RFC 3515) in shared memory, with target policy, timeouts and statistics.

## Admin Guide


### Overview

*rust_refer_handler* follows each call transfer from the REFER that asks
for it to the NOTIFY that reports how it ended. A transfer is keyed by the
Call-ID of its REFER; the NOTIFYs of the implicit `refer` subscription travel
in the same dialog, so they carry the same Call-ID and find the transfer.

A transfer moves through four states, driven by the status code of the
`message/sipfrag` body of each NOTIFY:

| State     | Reached by |
|-----------|------------|
| `pending` | the REFER was tracked; no NOTIFY yet |
| `trying`  | a NOTIFY reporting a 1xx |
| `success` | a NOTIFY reporting a 2xx (final) |
| `failed`  | a NOTIFY reporting a 3xx-6xx, or no final NOTIFY within [transfer_timeout_secs](#transfer_timeout_secs-integer) (final) |

Final states stay final: a later NOTIFY is counted (`notify_count`) but does
not change the status. A sipfrag code outside 100-699 changes nothing.

Transfers get into the table in one of two ways:

- **From the script** (the default): call
  [handle_refer()](#handle_referrefer_to) or
  [handle_attended_refer()](#handle_attended_referrefer_to-replaces) for a
  REFER and [handle_notify()](#handle_notifycall_id-status) for a NOTIFY.
- **Automatically** with [auto_process](#auto_process-integer): the module
  hooks every dialog created by the *dialog* module and tracks in-dialog
  REFERs and `refer`-event NOTIFYs with no script call.

The script can then ask for a transfer's state with
[refer_status()](#refer_statuscall_id), restrict where calls may be
transferred to with [allowed_targets](#allowed_targets-string), and prepare
the NOTIFYs it sends itself with
[send_refer_notify()](#send_refer_notifycall_id-status).

#### Shared state and housekeeping

All transfers live in one table in OpenSIPS shared memory, allocated at
startup with room for [max_pending](#max_pending-integer) transfers and
protected by one cross-process lock. A REFER handled by one SIP worker is
moved on by a NOTIFY that lands on any other worker, and the MI process
([refer_show](#refer_show)) sees every transfer. The statistics are native
OpenSIPS statistics, so they are module-wide too.

There is no timer process. Housekeeping (failing transfers past
[transfer_timeout_secs](#transfer_timeout_secs-integer), forgetting those
past [expire_secs](#expire_secs-integer)) runs at most once a second, from
whichever process next calls into the module: a script function other than
[check_transfer_target()](#check_transfer_targetrefer_to), an `auto_process`
callback, or MI `refer_show`. On an idle proxy a timeout is therefore
noticed (and counted, and published) only when the next such call happens;
[refer_status()](#refer_statuscall_id) always sweeps first, so it never
reports a transfer as pending once its timeout has passed (within the
one-second granularity).

When the table is full, a new REFER triggers an immediate sweep; if nothing
is old enough to be forgotten, the REFER is not tracked (the function returns
-1 and an error is logged).

### Dependencies


#### OpenSIPS Modules

- *dialog* — only with [auto_process](#auto_process-integer) set; load it
  before this module. Without it, startup fails when `auto_process` is on.

#### External Libraries or Applications

None at run time. Building the module needs a Rust toolchain (cargo); see
the [rust module](../rust/README.md).

### Exported Parameters


#### max_pending (integer)

How many transfers the shared table holds, for all workers together. Each
transfer takes a little over 800 bytes of shared memory (Call-ID up to 256
bytes, Refer-To and Replaces up to 256 bytes each), so the default needs
under 1 MB. Size it for the transfers started within
[expire_secs](#expire_secs-integer), since finished transfers stay in the
table until they expire. A value of 0 or less uses the default, with a
warning.

Default value is 1000.

```opensips
modparam("rust_refer_handler", "max_pending", 5000)
```

#### expire_secs (integer)

Seconds after its REFER that a transfer is forgotten, whatever its state.
Until then, [refer_status()](#refer_statuscall_id) and
[refer_show](#refer_show) can report how it ended. Keep it longer than
[transfer_timeout_secs](#transfer_timeout_secs-integer); otherwise
unfinished transfers are dropped before they can time out (startup logs a
warning). A value of 0 or less uses the default, with a warning.

Default value is 300.

```opensips
modparam("rust_refer_handler", "expire_secs", 600)
```

#### auto_process (integer)

When 1, the module registers a callback for every dialog the *dialog*
module creates (`create_dialog()`), and inside those dialogs:

- an in-dialog REFER is tracked as [handle_refer()](#handle_referrefer_to)
  would, under the dialog's Call-ID, with
  [allowed_targets](#allowed_targets-string) applied. A `Replaces` carried
  in the Refer-To URI (`<sip:...?Replaces=...>`, the attended-transfer form)
  is decoded and stored with the transfer;
- an in-dialog NOTIFY whose Event package is `refer` (parameters such as
  `;id=` are ignored) is fed to the state machine with the status code of
  its sipfrag body.

The callbacks only record; they do not refuse a REFER. A target outside
`allowed_targets` is not tracked and counts as `blocked`, but the request is
routed as the script decides. Use
[check_transfer_target()](#check_transfer_targetrefer_to) in the script to
reject it. Do not also call `handle_refer()` for in-dialog REFERs with
`auto_process` on: the transfer would be recorded twice and `handled`
counted twice.

Default value is 0 (off).

```opensips
loadmodule "dialog.so"
loadmodule "rust_refer_handler.so"
modparam("rust_refer_handler", "auto_process", 1)
```

#### allowed_targets (string)

Comma-separated glob patterns for the transfer targets that are allowed.
`*` matches any run of characters, `?` exactly one; matching is
case-insensitive and must cover the whole URI.

Patterns are matched against the **URI only**: the part inside `<...>` when
present, without the display name, URI parameters (`;transport=...`) or
headers (`?Replaces=...`). This is what keeps a look-alike host
(`sip:carol@example.com.evil.example.org`) or a stuffed header from
matching `sip:*@example.com`. A Refer-To with no URI never matches.

The list is enforced by [handle_refer()](#handle_referrefer_to),
[handle_attended_refer()](#handle_attended_referrefer_to-replaces),
`auto_process`, and checked on demand by
[check_transfer_target()](#check_transfer_targetrefer_to). Empty or unset:
every target is allowed. The list is read once at startup.

Default value is "" (all targets allowed).

```opensips
modparam("rust_refer_handler", "allowed_targets", "sip:*@example.com, sip:+1???@pbx.example.net")
```

#### publish_events (integer)

When 1, every status change of a transfer is logged at NOTICE level as an
`E_REFER_STATUS` line with a JSON payload, and counted in
`events_published`:

```text
EVENT E_REFER_STATUS {"call_id":"a84b4c76e66710","refer_to":"<sip:carol@example.com>","status":"success"}
```

`status` is `pending` when a REFER is tracked, then `trying`, `success` or
`failed` (including timeouts). These are log lines for log shippers; they are
not raised through the OpenSIPS event interface, so `event_route` and
`subscribe_event` do not see them.

Default value is 0 (off).

```opensips
modparam("rust_refer_handler", "publish_events", 1)
```

#### transfer_timeout_secs (integer)

Seconds after its REFER within which a transfer must reach a final state.
A transfer still `pending` or `trying` after that is marked `failed`
(`timed_out` in [refer_show](#refer_show)) and counted in `timed_out` and
`failed`. A final NOTIFY that arrives later no longer changes it. See
[Shared state and housekeeping](#shared-state-and-housekeeping) for when the
check runs. A value of 0 or less uses the default, with a warning.

Default value is 30.

```opensips
modparam("rust_refer_handler", "transfer_timeout_secs", 60)
```

#### reconnect_on_failure (integer)

When 1, [refer_status()](#refer_statuscall_id) sets
`$var(refer_reconnect)` to 1 for a transfer that failed (by NOTIFY or by
timeout), as a signal to the script to reconnect the original parties. The
module itself sends nothing; what "reconnect" means (re-INVITE, retrieving
from hold, a B2BUA action) is up to the script.

Default value is 0 (off).

```opensips
modparam("rust_refer_handler", "transfer_timeout_secs", 30)
modparam("rust_refer_handler", "reconnect_on_failure", 1)
```

### Exported Functions

All functions take their arguments as strings, which may hold variables
(`$ci`, `$hdr(Refer-To)`, `$rb`), and can be used from REQUEST_ROUTE,
FAILURE_ROUTE and ONREPLY_ROUTE. Return code -2 means a missing argument
or an internal error; it is logged.

#### handle_refer(refer_to)

Tracks a blind transfer: a new `pending` transfer under the Call-ID of the
current message, with `refer_to` (normally `$hdr(Refer-To)`) as its target.
A REFER with a Call-ID already tracked starts that transfer over.

Parameters:

- *refer_to* (string) — the Refer-To value.

Return codes:

- **1** — tracked.
- **-1** — not tracked: the target is outside
  [allowed_targets](#allowed_targets-string) (counted in `blocked`).
- **-2** — no Refer-To or no Call-ID, or the Call-ID is longer than 256
  bytes.
- **-3** — not tracked: the table is full of transfers younger than
  [expire_secs](#expire_secs-integer) (logged as an error; see
  [max_pending](#max_pending-integer)). A temporary condition: answer
  with a 5xx (for example `503`) rather than a refusal.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_refer_handler", "allowed_targets", "sip:*@example.com")

route {
    if (is_method("REFER")) {
        handle_refer($hdr(Refer-To));
        if ($rc == -3) {
            send_reply(503, "Service Unavailable");
            exit;
        }
        if ($rc < 0) {
            send_reply(403, "Transfer Not Allowed");
            exit;
        }
        send_reply(202, "Accepted");
        exit;
    }
}
```

#### handle_attended_refer(refer_to, replaces)

Tracks an attended transfer: as [handle_refer()](#handle_referrefer_to),
and stores the Replaces value (RFC 3891) that identifies the consultation
call. The value is percent-decoded and parsed into its Call-ID, `from-tag`
and `to-tag`; it is well formed only with a Call-ID and both tags.

Sets:

- `$var(refer_replaces)` — the `replaces` argument as given.
- `$var(refer_replaces_callid)`, `$var(refer_replaces_from_tag)`,
  `$var(refer_replaces_to_tag)` — its parts, only when it is well formed.

Parameters:

- *refer_to* (string) — the Refer-To value.
- *replaces* (string) — the Replaces value. Attended-transfer REFERs usually
  carry it inside the Refer-To URI (`?Replaces=...`); pass it from wherever
  your UAs put it.

Return codes:

- **1** — tracked, with a well-formed Replaces.
- **-1** — the Replaces is malformed (the transfer **is** tracked anyway,
  and a warning logged), or the transfer was not tracked for the reasons
  [handle_refer()](#handle_referrefer_to) gives -1.
- **-2** — a missing argument or Call-ID, or the Call-ID is longer than 256
  bytes.
- **-3** — not tracked: the table is full, as for
  [handle_refer()](#handle_referrefer_to).

```opensips
loadmodule "sipmsgops.so"

route {
    if (is_method("REFER")) {
        if (is_present_hf("Replaces")) {
            if (handle_attended_refer($hdr(Refer-To), $hdr(Replaces)))
                xlog("L_INFO", "attended transfer replacing $var(refer_replaces_callid)\n");
        } else {
            handle_refer($hdr(Refer-To));
        }
        send_reply(202, "Accepted");
        exit;
    }
}
```

#### handle_notify(call_id, status)

Feeds a NOTIFY to the transfer tracked under `call_id`. `status` is either
a bare status code (`"200"`) or a `message/sipfrag` body whose first line is
a status line (`SIP/2.0 200 OK`), so `$rb` can be passed as is.

Parameters:

- *call_id* (string) — the Call-ID of the transfer, normally `$ci`.
- *status* (string) — a status code or a sipfrag body.

Return codes:

- **1** — the transfer is tracked; its status moved on if the code calls
  for it (a final state stays final; a code outside 100-699 changes
  nothing).
- **-1** — no transfer is tracked under this Call-ID (counted in
  `unknown_notify`).
- **-2** — a missing argument, or no status code could be read from
  *status*.

```opensips
loadmodule "sipmsgops.so"

route {
    if (is_method("NOTIFY") && $hdr(Event) =~ "^refer") {
        if (!handle_notify($ci, $rb))
            xlog("L_INFO", "NOTIFY for an unknown transfer $ci\n");
        t_relay();
        exit;
    }
}
```

#### refer_status(call_id)

Reads the state of the transfer tracked under `call_id`, after running any
due housekeeping (so a timed-out transfer reads `failed`).

Sets:

- `$var(refer_status)` — `pending`, `trying`, `success`, `failed`, or
  `unknown` when nothing is tracked.
- `$var(refer_to)` — the stored Refer-To (first 256 bytes).
- `$var(refer_reconnect)` — integer 1 when the transfer failed and
  [reconnect_on_failure](#reconnect_on_failure-integer) is on, else 0.

When the transfer is unknown only `$var(refer_status)` is set; the other two
keep whatever they held.

Parameters:

- *call_id* (string) — the Call-ID of the transfer.

Return codes:

- **1** — found.
- **-1** — not tracked (never seen, or already forgotten after
  [expire_secs](#expire_secs-integer)).
- **-2** — a missing argument.

```opensips
modparam("rust_refer_handler", "reconnect_on_failure", 1)

route {
    route(check_transfer);
}

route[check_transfer] {
    if (refer_status($ci)) {
        xlog("L_INFO", "transfer $ci to $var(refer_to): $var(refer_status)\n");
        if ($var(refer_reconnect) == 1)
            xlog("L_WARN", "transfer $ci failed, reconnecting the parties\n");
    }
}
```

#### send_refer_notify(call_id, status)

Prepares a NOTIFY reporting on a tracked transfer, for a script that sends
the NOTIFYs itself (a proxy answering a REFER on a UA's behalf, a B2BUA).
The module does not send anything; it gives the values to put in the
request. Each call takes the next CSeq for that transfer, shared by all
workers, so concurrent calls never get the same number.

Sets:

- `$var(refer_notify_cseq)` — the CSeq number: 1, 2, 3... per transfer.
- `$var(refer_notify_body)` — the sipfrag body, e.g. `SIP/2.0 180 Ringing`.
- `$var(refer_notify_status)` — the status code.
- `$var(refer_notify_state)` — the Subscription-State to send: `active`
  for a 1xx, `terminated;reason=noresource` for a final code.

Parameters:

- *call_id* (string) — the Call-ID of the transfer.
- *status* (string) — a status code 100-699, or a sipfrag status line.

Return codes:

- **1** — prepared.
- **-1** — no transfer is tracked under this Call-ID.
- **-2** — a missing argument, or a status outside 100-699.

```opensips
route {
    route(notify_transfer);
}

route[notify_transfer] {
    if (send_refer_notify($ci, "200")) {
        xlog("L_INFO", "NOTIFY CSeq $var(refer_notify_cseq), Subscription-State: $var(refer_notify_state), body: $var(refer_notify_body)\n");
    }
}
```

#### check_transfer_target(refer_to)

Checks a target against [allowed_targets](#allowed_targets-string) without
tracking anything, so the script can reject a REFER before accepting it, or
apply the policy to requests the module tracks with `auto_process`. Does not
touch the statistics.

Parameters:

- *refer_to* (string) — a Refer-To value or a URI.

Return codes:

- **1** — allowed (always, when `allowed_targets` is empty).
- **-1** — not allowed.
- **-2** — a missing argument.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_refer_handler", "allowed_targets", "sip:*@example.com")

route {
    if (is_method("REFER") && !check_transfer_target($hdr(Refer-To))) {
        send_reply(403, "Transfer Target Not Allowed");
        exit;
    }
}
```

#### refer_stats()

Sets `$var(refer_stats)` to a JSON object with every statistic of the module
(see [Exported Statistics](#exported-statistics)), module-wide:

```json
{"handled":5,"succeeded":2,"failed":2,"timed_out":2,"expired":0,"blocked":1,"unknown_notify":1,"events_published":9,"pending":1}
```

Return codes: **1**, or **-2** if the variable cannot be set.

```opensips
route {
    refer_stats();
    xlog("L_INFO", "transfers: $var(refer_stats)\n");
}
```

#### refer_prometheus()

Sets `$var(refer_prom)` to the statistics in Prometheus text format, one
`# TYPE` line and one sample per statistic, named `opensips_refer_<name>`;
`pending` is a gauge, the rest are counters:

```text
# TYPE opensips_refer_handled counter
opensips_refer_handled 5
...
# TYPE opensips_refer_pending gauge
opensips_refer_pending 1
```

Return codes: **1**, or **-2** if the variable cannot be set.

```opensips
route {
    refer_prometheus();
    xlog("L_INFO", "$var(refer_prom)");
}
```

### Exported MI Functions


#### refer_show

Lists the statistics and every tracked transfer of every worker. Runs any
due housekeeping first. `created` and `updated` are Unix times in seconds;
`replaces` is empty for a blind transfer; `timed_out` is true for a
transfer failed by [transfer_timeout_secs](#transfer_timeout_secs-integer).

Parameters: none.

```bash
opensips-cli -x mi refer_show
```

```json
{
    "handled": 2,
    "succeeded": 1,
    "failed": 0,
    "timed_out": 0,
    "expired": 0,
    "blocked": 0,
    "unknown_notify": 0,
    "events_published": 0,
    "pending": 1,
    "transfers": [
        {
            "call_id": "a84b4c76e66710",
            "refer_to": "<sip:carol@example.com>",
            "replaces": "",
            "status": "success",
            "notify_count": 2,
            "created": 1797500000,
            "updated": 1797500003,
            "timed_out": false
        },
        {
            "call_id": "b93c5d87f77821",
            "refer_to": "<sip:dave@example.com>",
            "replaces": "cons-1@192.0.2.10;to-tag=a;from-tag=b",
            "status": "pending",
            "notify_count": 0,
            "created": 1797500010,
            "updated": 1797500010,
            "timed_out": false
        }
    ]
}
```

#### refer_clear

Forgets every tracked transfer at once and lowers `pending` accordingly.
The other statistics are left alone (use `reset_statistics` for those).
NOTIFYs for cleared transfers then count as `unknown_notify`.

Parameters: none.

```bash
opensips-cli -x mi refer_clear
```

```json
"OK"
```

### Exported Statistics

All statistics are native OpenSIPS statistics in shared memory, so they
count the work of every worker. Read them with
`opensips-cli -x mi get_statistics rust_refer_handler:` (or one by name,
e.g. `rust_refer_handler:pending`), or from the script with
[refer_stats()](#refer_stats) / [refer_prometheus()](#refer_prometheus).

#### handled

Counter: REFERs tracked (by script functions or `auto_process`), including
attended REFERs with a malformed Replaces and REFERs that restart a
tracked transfer.

#### succeeded

Counter: transfers that reached `success`.

#### failed

Counter: transfers that reached `failed`, by a NOTIFY or by timeout.

#### timed_out

Counter: transfers failed because no final NOTIFY came within
[transfer_timeout_secs](#transfer_timeout_secs-integer) (also counted in
`failed`).

#### expired

Counter: transfers forgotten after [expire_secs](#expire_secs-integer).

#### blocked

Counter: REFERs not tracked because their target is outside
[allowed_targets](#allowed_targets-string). Calls to
[check_transfer_target()](#check_transfer_targetrefer_to) are not counted.

#### unknown_notify

Counter: NOTIFYs for a Call-ID with no tracked transfer.

#### events_published

Counter: `E_REFER_STATUS` lines logged by
[publish_events](#publish_events-integer).

#### pending

Gauge: transfers tracked and not yet final. It goes down when a transfer
succeeds, fails, times out, expires unfinished, or is cleared by
[refer_clear](#refer_clear). Not reset by `reset_statistics`.

### Exported Pseudo-Variables

The module exports no pseudo-variables of its own. Its functions return
values in these script variables:

| Variable | Set by |
|---|---|
| `$var(refer_status)`, `$var(refer_to)`, `$var(refer_reconnect)` | [refer_status()](#refer_statuscall_id) |
| `$var(refer_replaces)`, `$var(refer_replaces_callid)`, `$var(refer_replaces_from_tag)`, `$var(refer_replaces_to_tag)` | [handle_attended_refer()](#handle_attended_referrefer_to-replaces) |
| `$var(refer_notify_cseq)`, `$var(refer_notify_body)`, `$var(refer_notify_status)`, `$var(refer_notify_state)` | [send_refer_notify()](#send_refer_notifycall_id-status) |
| `$var(refer_stats)` | [refer_stats()](#refer_stats) |
| `$var(refer_prom)` | [refer_prometheus()](#refer_prometheus) |

A function that fails leaves the variables it would have set unchanged,
except `$var(refer_status)`, which reads `unknown`. Check the return code
before using them.

### Example: transfers tracked by the dialog module

With `auto_process`, a proxy that keeps dialogs needs no transfer-specific
script code to track transfers; it only applies the target policy itself:

```opensips
loadmodule "sipmsgops.so"
loadmodule "rr.so"
loadmodule "dialog.so"
loadmodule "rust_refer_handler.so"
modparam("rust_refer_handler", "auto_process", 1)
modparam("rust_refer_handler", "allowed_targets", "sip:*@example.com")
modparam("rust_refer_handler", "transfer_timeout_secs", 30)
modparam("rust_refer_handler", "reconnect_on_failure", 1)

route {
    if (has_totag()) {
        if (is_method("REFER") && !check_transfer_target($hdr(Refer-To))) {
            send_reply(403, "Transfer Target Not Allowed");
            exit;
        }
        if (loose_route())
            t_relay();
        exit;
    }
    if (is_method("INVITE")) {
        record_route();
        create_dialog();
    }
    t_relay();
}
```

### Limitations

- A transfer is identified by the Call-ID of its REFER alone. Two transfers
  in one dialog at the same time (several REFERs, NOTIFYs told apart by
  `Event: refer;id=`) share one entry: the later REFER starts it over.
- Timeouts and expiry are noticed only when some process calls into the
  module (see [Shared state and housekeeping](#shared-state-and-housekeeping)).
- Call-IDs over 256 bytes are not tracked. Refer-To and Replaces values are
  stored truncated to 256 bytes (the policy check sees the whole value).
- [allowed_targets](#allowed_targets-string) is read at startup; there is no
  reload.
- [publish_events](#publish_events-integer) writes log lines, not OpenSIPS
  events.
- [send_refer_notify()](#send_refer_notifycall_id-status) only prepares the
  values; sending the NOTIFY is up to the script.
- [handle_refer()](#handle_referrefer_to) returns -1 both for a refused
  target and for a full table; the log (and the `blocked` counter, which
  counts only refusals) tells them apart.

### Changes from earlier versions

Earlier builds of this module (the April rewrite and the DocBook manual that
came with it) differ as follows:

- **A full table returns -3** from `handle_refer()` and
  `handle_attended_refer()`; it returned -1, the code of a refused
  target, so a script answered a temporary overload with a 403.
- **State is shared by all workers.** Transfers were tracked per worker
  process, so a NOTIFY handled by another worker than its REFER found
  nothing. [max_pending](#max_pending-integer) is now the size of the one
  shared table, not a per-worker limit.
- **Functions that did nothing now work:**
  [send_refer_notify()](#send_refer_notifycall_id-status),
  [check_transfer_target()](#check_transfer_targetrefer_to),
  [refer_stats()](#refer_stats) and [refer_prometheus()](#refer_prometheus)
  returned 1 without doing anything. `send_refer_notify()` now returns -1 for
  an untracked transfer and also sets `$var(refer_notify_state)`.
  `refer_stats()` / `refer_prometheus()` report module-wide values, not one
  worker's.
- **Parameters that were ignored now work:**
  [auto_process](#auto_process-integer),
  [publish_events](#publish_events-integer),
  [reconnect_on_failure](#reconnect_on_failure-integer) and
  [transfer_timeout_secs](#transfer_timeout_secs-integer).
- **[allowed_targets](#allowed_targets-string) is back** (it was not
  exported, so setting it stopped startup). It now matches the Refer-To URI
  only, not the whole header value.
- **[handle_notify()](#handle_notifycall_id-status)** accepts the sipfrag
  body (`$rb`) as well as a bare status code.
- **[handle_attended_refer()](#handle_attended_referrefer_to-replaces)**
  requires both `from-tag` and `to-tag` in Replaces for return code 1, and
  sets the new `$var(refer_replaces_callid)`, `$var(refer_replaces_from_tag)`
  and `$var(refer_replaces_to_tag)`.
- **[refer_status()](#refer_statuscall_id)** also sets `$var(refer_to)` and
  `$var(refer_reconnect)`.
- **Call-IDs up to 256 bytes** are tracked (was 64).
- **Out-of-range parameters:** `max_pending`, `expire_secs` and
  `transfer_timeout_secs` of 0 or less now fall back to their defaults with
  a warning (the old manual said they were clamped to 1).
- **Statistics:** new `timed_out`, `blocked`, `unknown_notify` and
  `events_published`. The old manual's `active_transfers` is `pending` and
  its `completed` is `succeeded`. `pending` is now kept right through
  timeouts, expiry and `refer_clear`. Prometheus metrics are named
  `opensips_refer_*` and carry `# TYPE` lines only.
- **MI [refer_show](#refer_show)** now lists every transfer of every worker,
  with its Replaces, NOTIFY count, times and timeout flag.
