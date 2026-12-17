# rust_credit_check

Prepaid credit checking for OpenSIPS: asks an HTTP billing API for an
account's balance, caches it for all workers, limits the call duration to
what the balance pays for, and posts a debit when the call ends.

## Admin Guide


### Overview

The module answers one question at call setup: does this account have
credit, and for how long? It asks an external billing API over HTTP, keeps
the answer in a shared cache so the next calls of the account do not ask
again, and puts the balance and the longest call it pays for into script
variables. Optionally it times each call and posts a debit to the billing
system when the call ends.

A balance query is a plain HTTP GET:

```text
GET {billing_url}?account={account}
```

The account is percent-encoded (only `A-Z a-z 0-9 - _ . ~` are sent as
they are), so an account such as `a&admin=1` cannot add query
parameters. If `billing_url` already holds a `?`, the account is appended
with `&`. The reply must be HTTP 200 with a JSON body holding a number at
the [balance_field](#balance_field-string) path, by default a top-level
`balance`:

```json
{"balance": 42.50}
```

Then:

- balance > 0: the check succeeds (return code 1).
  `$var(credit_max_duration)` is `balance / rate * 60` seconds, where the
  rate is [rate_per_min](#rate_per_min-integer) or, for
  [credit_check_dest()](#credit_check_destaccount-destination), the
  rate of the longest matching prefix in [rate_file](#rate_file-string).
- balance <= 0: the check fails (return code -1) and both variables are 0.
- the API cannot be reached, answers anything but 200, or the body has no
  number at the configured path: the [on_error](#on_error-string) policy
  decides (return code -2 for `deny`, 1 for `allow`).

The module does not end calls itself. Use `$var(credit_max_duration)` to
set the dialog lifetime (`$DLG_timeout` of the dialog module), and
[credit_recheck()](#credit_recheckaccount) from a dialog timeout route
to extend it while credit remains.

#### Shared state across workers

Everything the module keeps lives in OpenSIPS shared memory, so all SIP
workers (and timer processes) see the same state:

- **Balance cache.** A balance fetched by one worker serves every worker
  until [cache_ttl](#cache_ttl-integer) expires, a debit changes it, or
  [credit_clear()](#credit_clearaccount) drops it. It holds up to
  [cache_size](#cache_size-integer) accounts; when it is full, expired
  entries make room, and if none are expired the new balance is simply not
  cached (the check still uses it).
- **Timed calls.** With [debit_on_end](#debit_on_end-integer) set, a
  successful check starts timing the call under its Call-ID. The BYE may
  be handled by any worker: [credit_end()](#credit_endaccount) finds the
  call by the BYE's Call-ID and debits the account the call was checked
  for. Up to [max_calls](#max_calls-integer) calls are timed at once;
  when the table is full, calls started more than a day ago are dropped
  to make room.
- **Failover flag.** When the primary billing API fails and
  [billing_url_backup](#billing_url_backup-string) is set, every worker
  moves to the backup at once (see below).

Each worker keeps only its own HTTP client (a keep-alive connection pool)
and its own debit sender.

#### Billing failover

When the primary cannot be reached (connection error, timeout) or answers
5xx, and a backup URL is configured, the module switches all workers to
the backup for [failover_timeout_secs](#failover_timeout_secs-integer)
and retries the same query there. The switch is counted once in the
`failovers` statistic and logged once. After the timeout, the next query
tries the primary again. A 4xx answer from the primary is not a failover
reason: it is an error handled by `on_error`. Without a backup URL every
failure goes straight to `on_error`.

#### Debits

[credit_end()](#credit_endaccount) and
[credit_debit()](#credit_debitaccount-duration_secs) queue a JSON debit
and return at once; a background thread of the worker POSTs it to
[debit_url](#debit_url-string):

```text
POST {debit_url}
Content-Type: application/json

{"account":"alice","duration_secs":180,"cost":3.0}
```

`cost` is `duration_secs * rate / 60`, rounded to two decimals, where
`rate` is the rate the call was checked at: the destination's rate for
[credit_check_dest()](#credit_check_destaccount-destination),
`rate_per_min` otherwise (and always for `credit_debit()`).
The body is built by a JSON serializer, so quotes or backslashes in the
account cannot change its structure. Each worker queues up to 256
debits; a debit that does not fit is dropped and counted in
`debits_dropped`. Delivery is not retried (a debit that timed out may
have been booked); one that the debit URL refuses (non-2xx) or never
answers is counted in `debits_failed`. An `https://` debit URL is
checked against the system CAs and [tls_ca_file](#tls_ca_file-string).
A queued debit also drops the
account's cached balance, so the next check fetches the new balance.

#### Script variables

The checks set these `$var` variables for the rest of the route:

| Variable | Set by | Value |
|---|---|---|
| `$var(credit_balance)` | all checks | balance with 2 decimals; `0.00` when the balance is zero or negative |
| `$var(credit_max_duration)` | all checks | integer seconds the balance pays for; 0 without credit |
| `$var(credit_rate)` | `credit_check_dest()` | the rate used, 4 decimals |
| `$var(credit_stats)` | `credit_stats()` | JSON object of the statistics |
| `$var(credit_prom)` | `credit_prometheus()` | the statistics in Prometheus text format |

On an error (return code -2, or 1 under `on_error` `allow`) the check
variables are not set: they keep whatever value they had.

#### Events

With [publish_events](#publish_events-integer) set, the module writes
NOTICE log lines that log collectors can pick up:

```text
EVENT E_CREDIT_DENIED {"account":"alice"}
EVENT E_CREDIT_DEBIT {"account":"alice","amount":3.00}
```

`E_CREDIT_DENIED` is written when a check finds no credit,
`E_CREDIT_DEBIT` when a debit is queued. These are log lines only, not
OpenSIPS EVI events.


### Dependencies


#### OpenSIPS Modules


None. To limit call duration with the result, load the *dialog* module
and set `$DLG_timeout`.


#### External Libraries or Applications


- A Rust toolchain (cargo) to build the module; the HTTP client (with
  rustls for HTTPS) is compiled into it, so nothing is needed at run time.
- A billing API reachable at [billing_url](#billing_url-string), and one
  at [debit_url](#debit_url-string) if debits are used.


### Exported Parameters


#### billing_url (string)

Base URL of the balance API. The module appends `?account=<account>` (or
`&account=` if the URL already has a query). Required: OpenSIPS does not
start without it.

*Default value is empty (must be set).*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
```


#### billing_url_backup (string)

Backup balance API. Used for
[failover_timeout_secs](#failover_timeout_secs-integer) after the
primary cannot be reached or answers 5xx, by all workers at once.

*Default value is empty (no failover).*

```opensips
modparam("rust_credit_check", "billing_url", "http://192.0.2.10:8080/balance")
modparam("rust_credit_check", "billing_url_backup", "http://192.0.2.11:8080/balance")
```


#### failover_timeout_secs (integer)

How long, in seconds, all queries go to the backup after the primary
failed. After it, the next query tries the primary again. Negative values
count as 0 (the primary is retried on the next query).

*Default value is 30.*

```opensips
modparam("rust_credit_check", "billing_url", "http://192.0.2.10:8080/balance")
modparam("rust_credit_check", "billing_url_backup", "http://192.0.2.11:8080/balance")
modparam("rust_credit_check", "failover_timeout_secs", 60)
```


#### balance_field (string)

Where the balance is in the JSON reply: a field name, or a dot-separated
path into nested objects. The value there must be a JSON number (a string
such as `"42.5"` is not accepted). Also used for each entry of the
[cache_warmup_url](#cache_warmup_url-string) reply.

*Default value is "balance".*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
# reads {"data":{"account":{"balance":42.5}}}
modparam("rust_credit_check", "balance_field", "data.account.balance")
```


#### cache_ttl (integer)

How long, in seconds, a fetched balance is used before the API is asked
again. 0 disables the cache: every check queries the API. A shorter TTL
follows the billing system more closely at the cost of more queries;
debits made through this module refresh the account anyway.

*Default value is 300.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "cache_ttl", 60)
```


#### cache_size (integer)

How many accounts the shared balance cache holds. Shared memory for it is
taken at startup (about 160 bytes per entry). When it is full, expired
entries make room; failing that, new balances are not cached. Must be
positive, or OpenSIPS does not start.

*Default value is 4096.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "cache_size", 20000)
```


#### max_calls (integer)

How many calls can be timed for debit at once (only used with
[debit_on_end](#debit_on_end-integer)). Shared memory for it is taken at
startup (about 420 bytes per entry). When it is full, calls started more
than 24 hours ago are dropped; failing that, the new call is not timed and
an error is logged. Must be positive, or OpenSIPS does not start.

*Default value is 4096.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "max_calls", 10000)
```


#### http_timeout (integer)

Timeout, in seconds, of a balance query, clamped to 1..60. Checks block
the SIP worker while they query, so keep it short. Debits use the larger
of this value and 2 seconds.

*Default value is 2.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "http_timeout", 1)
```


#### pool_size (integer)

Idle keep-alive connections each worker keeps per billing host. Values
of 0 or less mean 4.

*Default value is 4.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "pool_size", 8)
```


#### tls_ca_file (string)

PEM file of one or more extra CA certificates, added to the system CAs,
for an `https://` balance, warmup or debit URL signed by a private CA. A
file that cannot be read or holds no certificate stops OpenSIPS from
starting.

*Default value is empty (system CAs only).*

```opensips
modparam("rust_credit_check", "billing_url", "https://billing.example.com/balance")
modparam("rust_credit_check", "tls_ca_file", "/etc/opensips/billing-ca.pem")
```


#### rate_per_min (integer)

Cost units per minute of call, used for `$var(credit_max_duration)`
(`balance / rate_per_min * 60`) and for debit costs. A value of 0 or less
is accepted with a warning and makes every max duration 0. For fractional
or per-destination rates use [rate_file](#rate_file-string).

*Default value is 1.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "rate_per_min", 2)
```


#### rate_file (string)

CSV file of per-prefix rates, read once at startup and used by
[credit_check_dest()](#credit_check_destaccount-destination). One
`prefix,rate_per_min` per line; `#` starts a comment line; rates may be
fractional. Lines with an empty prefix or a rate that is not a positive
number are skipped. The longest prefix that starts the destination wins;
destinations that match no prefix use `rate_per_min` (at least 1). A file
that cannot be read stops OpenSIPS from starting.

```text
# prefix,rate_per_min
1,0.50
44,1.00
4420,0.80
```

*Default value is empty (no rate table).*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "rate_file", "/etc/opensips/rates.csv")
```


#### on_error (string)

What a check returns when the balance cannot be had (API unreachable,
non-200 answer, no number at `balance_field`): `deny` returns -2
(fail closed), `allow` returns 1 (fail open). Case-insensitive; any other
value logs a warning and acts as `deny`. Under `allow`, the call is let
through without `$var` values; with `debit_on_end` it is still timed, so
[credit_end()](#credit_endaccount) bills it.

*Default value is "deny".*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "on_error", "allow")
```


#### debit_url (string)

URL the debits are POSTed to. Without it,
[credit_end()](#credit_endaccount) and
[credit_debit()](#credit_debitaccount-duration_secs) return -2.

*Default value is empty (no debits).*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "debit_url", "http://127.0.0.1:8080/debit")
```


#### debit_on_end (integer)

When 1, every successful check (`credit_check()`,
`credit_check_dest()`, `credit_check_async()`) starts timing the call
under the request's Call-ID, for [credit_end()](#credit_endaccount).
A Call-ID already timed (a retransmission or spiral) keeps its first
start time.

*Default value is 0 (calls are not timed).*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "debit_url", "http://127.0.0.1:8080/debit")
modparam("rust_credit_check", "debit_on_end", 1)
```


#### cache_warmup_url (string)

URL fetched once at startup (by the first SIP worker) to fill the shared
cache before traffic arrives. The reply must be a JSON array of objects,
each with a string `account` and a number at `balance_field`; other
entries are skipped. Failures are logged as warnings and do not stop
startup.

```json
[{"account":"alice","balance":42.5},{"account":"bob","balance":10.0}]
```

*Default value is empty (no warmup).*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "cache_warmup_url", "http://127.0.0.1:8080/all_accounts")
```


#### recheck_interval_secs (integer)

Accepted for compatibility but not used: the module does not schedule
re-checks. Set the re-check interval with `$DLG_timeout` and call
[credit_recheck()](#credit_recheckaccount) from a dialog timeout route.

*Default value is 0.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "recheck_interval_secs", 0)
```


#### publish_events (integer)

When 1, writes `E_CREDIT_DENIED` and `E_CREDIT_DEBIT` NOTICE log lines
(see [Events](#events)).

*Default value is 0.*

```opensips
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "publish_events", 1)
```


### Exported Functions

All functions can be used from REQUEST_ROUTE, FAILURE_ROUTE and
ONREPLY_ROUTE (the dialog timeout route runs as a request route). String
parameters may contain script variables. A missing or unusable parameter
returns -2.


#### credit_check(account)

Checks the balance of *account*: from the shared cache when it holds a
fresh one, else from the billing API (blocking the worker for up to
`http_timeout`). Sets `$var(credit_balance)` and
`$var(credit_max_duration)`. With `debit_on_end`, a successful check
starts timing the call.

Parameters:

- *account* (string) - the account to check, typically `$fU`.

Return codes:

- *1* - the balance is positive (or the query failed and `on_error` is
  `allow`).
- *-1* - the balance is zero or negative.
- *-2* - the query failed and `on_error` is `deny`, or a bad parameter.

```opensips
loadmodule "dialog.so"
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")

route {
    if (is_method("INVITE") && !has_totag()) {
        credit_check($fU);
        $var(rc) = $rc;
        if ($var(rc) == -1) {
            sl_send_reply(402, "Payment Required");
            exit;
        }
        if ($var(rc) < 0) {
            sl_send_reply(503, "Billing Unavailable");
            exit;
        }
        create_dialog();
        $DLG_timeout = $var(credit_max_duration);
        xlog("L_INFO", "$fU: balance=$var(credit_balance) max=$var(credit_max_duration)s\n");
    }
}
```


#### credit_check_dest(account, destination)

Like [credit_check()](#credit_checkaccount), but the max duration uses
the rate of the longest [rate_file](#rate_file-string) prefix that
starts *destination*, and `$var(credit_rate)` is set to that rate.
Without a rate file it uses `rate_per_min`. The rate sets the max
duration and the cost of the call's debit (see [Debits](#debits)).

Parameters:

- *account* (string) - the account to check.
- *destination* (string) - the dialled number, typically `$rU`.

Return codes: as for `credit_check()`.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "rate_file", "/etc/opensips/rates.csv")

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!credit_check_dest($fU, $rU)) {
            sl_send_reply(402, "Payment Required");
            exit;
        }
        xlog("L_INFO", "rate=$var(credit_rate) max=$var(credit_max_duration)s\n");
    }
}
```


#### credit_check_async(account)

The same as [credit_check()](#credit_checkaccount) in every respect,
including statistics. It is not an asynchronous function: on a cache miss
it blocks the worker like `credit_check()`. It is kept for existing
scripts; combine either function with
[cache_warmup_url](#cache_warmup_url-string) to avoid queries at call
setup.

Parameters:

- *account* (string) - the account to check.

Return codes: as for `credit_check()`.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "cache_warmup_url", "http://127.0.0.1:8080/all_accounts")

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!credit_check_async($fU)) {
            sl_send_reply(402, "Payment Required");
            exit;
        }
    }
}
```


#### credit_recheck(account)

Queries the billing API for *account* without looking at the cache,
caches the fresh balance and sets `$var(credit_balance)` and
`$var(credit_max_duration)`. It does not start timing a call and is
counted in `rechecks`, not in `checked`/`allowed`/`denied`. Meant for a
dialog timeout route, to extend a call while credit remains.

In the dialog timeout route the SIP message is a placeholder, so `$fU`
is empty there: keep the account in a dialog variable.

Parameters:

- *account* (string) - the account to check.

Return codes: as for `credit_check()`.

```opensips
loadmodule "dialog.so"
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!credit_check($fU)) {
            sl_send_reply(402, "Payment Required");
            exit;
        }
        create_dialog();
        $dlg_val(credit_acct) = $fU;
        # look again after at most 60 s
        if ($var(credit_max_duration) > 60)
            $DLG_timeout = 60;
        else
            $DLG_timeout = $var(credit_max_duration);
        dlg_on_timeout("credit_timeout");
    }
}

route[credit_timeout] {
    if (credit_recheck($dlg_val(credit_acct)) && $var(credit_max_duration) > 0) {
        if ($var(credit_max_duration) > 60)
            $DLG_timeout = 60;
        else
            $DLG_timeout = $var(credit_max_duration);
    }
    # otherwise the dialog ends after this route
}
```


#### credit_end(account)

Ends the call timed under this request's Call-ID (normally the BYE) and
queues its debit: duration from the answer (see
[credit_answer()](#credit_answer)) or, if that was not reported, from the
successful check, to now; cost at the rate the call was checked at. The call is found by Call-ID, so it works whichever worker
checked the INVITE and whichever side hangs up. The debit goes to the
account the call was checked for; *account* is only compared with it and
a difference is logged at debug level. Each call is debited once: a
second `credit_end()` for the same Call-ID returns -1.

Parameters:

- *account* (string) - the account expected to own the call.

Return codes:

- *1* - the debit is queued.
- *-1* - no call is timed under this Call-ID (not checked, checked
  without `debit_on_end`, already ended or dropped, or no Call-ID
  header).
- *-2* - `debit_url` is not set (the call timing is still consumed),
  the worker's debit queue is full (the debit is dropped), or a bad
  parameter.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "debit_url", "http://127.0.0.1:8080/debit")
modparam("rust_credit_check", "debit_on_end", 1)

route {
    if (has_totag()) {
        if (is_method("BYE"))
            credit_end($fU);
        t_relay();
        exit;
    }
    if (is_method("INVITE")) {
        if (!credit_check($fU)) {
            sl_send_reply(402, "Payment Required");
            exit;
        }
        t_relay();
    }
}
```


#### credit_answer()

Reports that the call of this message's Call-ID was answered: from now
on it is timed for its debit, so ringing time is not billed. Call it in
an `onreply_route` on a 2xx reply to the INVITE. Only the first answer
counts; a retransmitted or forked 2xx changes nothing. Without it, a
call is timed from its successful check.

Return codes:

- *1* - the call is timed from now.
- *-1* - no call is timed under this Call-ID, or it was already
  answered.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "debit_url", "http://127.0.0.1:8080/debit")
modparam("rust_credit_check", "debit_on_end", 1)

route {
    if (is_method("INVITE") && !has_totag()) {
        if (!credit_check($fU)) {
            sl_send_reply(402, "Payment Required");
            exit;
        }
        t_on_reply("credit_answer");
        t_on_failure("credit_unanswered");
        t_relay();
    }
}

onreply_route[credit_answer] {
    if (t_check_status("2[0-9][0-9]"))
        credit_answer();
}

failure_route[credit_unanswered] {
    credit_drop();
}
```

#### credit_drop()

Forgets the call of this message's Call-ID without a debit: for a call
that was not answered, from a `failure_route` (see the example of
[credit_answer()](#credit_answer)) or on a CANCEL. Without it, the timing
of an unanswered call stays in the table until a day has passed and room
is needed (see [max_calls](#max_calls-integer)).

Return codes:

- *1* - the call is forgotten.
- *-1* - no call is timed under this Call-ID.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "debit_on_end", 1)

route {
    if (is_method("CANCEL")) {
        credit_drop();
        t_relay();
        exit;
    }
}
```

#### credit_debit(account, duration_secs)

Queues a debit for *account* and *duration_secs* seconds, costed at
`rate_per_min`, without any call timing. Works with or without
`debit_on_end`; useful when the duration comes from elsewhere (for example
`$DLG_lifetime` in a dialog hangup route). Negative durations count as 0.
The account's cached balance is dropped.

Parameters:

- *account* (string) - the account to debit.
- *duration_secs* (integer) - the duration to bill, in seconds.

Return codes:

- *1* - the debit is queued.
- *-2* - `debit_url` is not set, the queue is full, or a bad parameter.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")
modparam("rust_credit_check", "debit_url", "http://127.0.0.1:8080/debit")

route {
    if (is_method("BYE")) {
        $var(secs) = 180;
        credit_debit($fU, $var(secs));
    }
}
```


#### credit_clear(account)

Drops the cached balance of *account* for all workers, so the next check
asks the billing API. Use it when the billing system tells you a balance
changed (a top-up, for example).

Parameters:

- *account* (string) - the account to forget.

Return codes:

- *1* - done (also when nothing was cached).
- *-2* - a bad parameter.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")

route {
    if (is_method("NOTIFY") && $hdr(Event) == "balance-update") {
        credit_clear($fU);
        sl_send_reply(200, "OK");
        exit;
    }
}
```


#### credit_stats()

Puts the module statistics, module-wide, into `$var(credit_stats)` as a
JSON object, plus two gauges that are not OpenSIPS statistics:
`cached_accounts` (entries in the balance cache) and `timed_calls` (calls
being timed).

```json
{"checked":8,"allowed":8,"denied":0,"errors":0,"cache_hits":7,"cache_misses":1,"debits_sent":8,"debits_dropped":0,"failovers":0,"rechecks":0,"cached_accounts":0,"timed_calls":0}
```

Return codes: *1*, or *-2* if the variable cannot be set.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")

route {
    if (is_method("OPTIONS")) {
        credit_stats();
        xlog("L_INFO", "credit stats: $var(credit_stats)\n");
    }
}
```


#### credit_prometheus()

Puts the same values into `$var(credit_prom)` in Prometheus text format:
each statistic as `opensips_credit_<name>` of type counter, and
`opensips_credit_cached_accounts` / `opensips_credit_timed_calls` as
gauges. Serve it from an HTTP route (for example with the httpd module)
to let Prometheus scrape it.

```text
# TYPE opensips_credit_checked counter
opensips_credit_checked 8
...
# TYPE opensips_credit_timed_calls gauge
opensips_credit_timed_calls 0
```

Return codes: *1*, or *-2* if the variable cannot be set.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_credit_check", "billing_url", "http://127.0.0.1:8080/balance")

route {
    if (is_method("OPTIONS")) {
        credit_prometheus();
        xlog("L_DBG", "$var(credit_prom)\n");
    }
}
```


### Exported MI Functions

None. Read the statistics with `get_statistics` (below).


### Exported Statistics

All statistics are OpenSIPS counters, shared by all processes, in the
`rust_credit_check` group:

```bash
opensips-cli -x mi get_statistics rust_credit_check:
```


#### checked

Checks made by `credit_check()`, `credit_check_dest()` and
`credit_check_async()` with a valid account parameter.


#### allowed

Checks that found a positive balance (not counting `credit_recheck()`).


#### denied

Checks that found a zero or negative balance (not counting
`credit_recheck()`).


#### errors

Balance queries that failed: API unreachable, non-200 answer, or no
number at `balance_field` (rechecks included).


#### cache_hits

Balances served from the shared cache.


#### cache_misses

Balances fetched from the billing API, including every
`credit_recheck()`.


#### debits_sent

Debits queued for delivery. A queued debit may still fail to reach the
billing API; such failures are neither logged nor counted.


#### debits_dropped

Debits dropped because the worker's debit queue was full.


#### debits_failed

Debits the debit URL refused (non-2xx) or never answered.


#### failovers

Switches from the primary billing URL to the backup.


#### rechecks

Calls to `credit_recheck()`.


### Limitations

- Balance queries are synchronous: a cache miss blocks the SIP worker
  for up to `http_timeout`. There is no asynchronous variant, despite
  the name of `credit_check_async()`.
- The module does not see replies or failures by itself: a script that
  does not call [credit_answer()](#credit_answer) bills ringing time,
  and one that does not call [credit_drop()](#credit_drop) keeps the
  timing of an unanswered call until it is a day old and room is needed.
- Only BYEs that pass through the script can be debited by
  `credit_end()`. Calls ended by OpenSIPS itself (a dialog timeout with
  BYE generation) need `credit_debit()` from a dialog hangup route.
- `rate_per_min` is an integer; fractional rates need a
  [rate_file](#rate_file-string).
- Debits are sent once, with no retry.
- The timing table and the cache are not kept across restarts; calls in
  progress at a restart are not debited.
- Accounts longer than 128 bytes are checked but neither cached nor
  timed; Call-IDs longer than 256 bytes are not timed.


### Changes from earlier versions

- The module now registers as `rust_credit_check` (it registered as
  `credit_check`, so `modparam("rust_credit_check", ...)` failed).
- The balance cache, the timed calls, the failover state and the
  statistics are shared by all workers instead of kept per worker.
  `credit_clear()` and debits now refresh the balance for every worker;
  the warmup URL is fetched once, not by every worker.
- New parameters [cache_size](#cache_size-integer) and
  [max_calls](#max_calls-integer) size the shared tables.
- Calls are timed per Call-ID instead of per account: two calls of one
  account no longer share a start time, and `credit_end()` debits the
  account the call was checked for, found by the BYE's Call-ID, from any
  worker. Its argument no longer selects the call.
- `credit_end()` without `debit_url` now returns -2 (it returned 1 and
  only logged).
- A primary billing API that cannot be reached now triggers failover;
  only 5xx answers did.
- The account is percent-encoded in the query URL and the debit body is
  built by a JSON serializer.
- Statistics are native OpenSIPS statistics (`get_statistics
  rust_credit_check:`); `credit_stats()` and `credit_prometheus()` report
  them module-wide instead of per worker. The Prometheus metric names
  changed from `rust_credit_check_<name>` to `opensips_credit_<name>`
  (without `# HELP` lines), and both outputs gained `cached_accounts` and
  `timed_calls`.
- The rate file is read once at startup; an unreadable `rate_file` now
  stops OpenSIPS from starting instead of silently using `rate_per_min`.
- **Billing:** debits are costed at the rate the call was checked at
  (the destination's, for `credit_check_dest()`); they used
  `rate_per_min` for every call. A call let through by `on_error=allow`
  is now timed and billed; it was not billed at all. New functions
  [credit_answer()](#credit_answer) (bill from the answer, not the
  INVITE) and [credit_drop()](#credit_drop) (forget an unanswered call).
- Debits use [tls_ca_file](#tls_ca_file-string) (they trusted only the
  system CAs), and a debit the URL refuses is counted in the new
  statistic [debits_failed](#debits_failed). A `tls_ca_file` that
  cannot be read or holds no certificate now stops the start; it was
  ignored silently.
- `recheck_interval_secs` has no effect (it never had); `rate_per_min`,
  `http_timeout` and `pool_size` are not clamped to 1 as earlier
  documentation said (see each parameter).


<!-- CONTRIBUTORS -->

### License

All documentation files (i.e. .md extension) are licensed under the Creative Common License 4.0
