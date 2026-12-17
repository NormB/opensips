# rust_http_webhook

Fire-and-forget HTTP(S) POST webhooks from the OpenSIPS script, with retries, batching and shared delivery statistics.

## Admin Guide

### Overview

*rust_http_webhook* sends a string built in the routing script (usually
a small JSON document made of pseudo-variables) as the body of an HTTP
POST to one or more URLs. [webhook()](#webhookpayload) only hands the
payload over and returns at once: SIP processing never waits for the
HTTP server. Typical receivers are CDR collectors, fraud or analytics
pipelines and chat or alerting hooks.

Delivery is best effort. A payload is kept in memory only; it is lost
if OpenSIPS stops before it is delivered, and it is dropped (and
counted) when the worker already holds as many payloads as
[max_queue](#max_queue-integer) allows. Use something else when every
event must arrive.

#### How it works

Each SIP worker process has its own dispatcher: one background thread
running an HTTP client, started the first time the process calls
[webhook()](#webhookpayload), [webhook_stats()](#webhook_stats) or
[webhook_prometheus()](#webhook_prometheus). Processes that never call
them start no thread. Payloads do not move between workers.

- **Fan-out.** With several URLs in [url](#url-string), every payload
  goes to every URL. Each URL is handled on its own: a slow or failing
  endpoint does not hold back delivery to the others, but the payload
  keeps its place in the queue until the last URL is done with it.
- **The bound.** [max_queue](#max_queue-integer) counts the payloads a
  worker holds, waiting *and* in flight together, retries included. A
  payload gives its place back only when every URL has accepted it or
  given up. So an endpoint that is down or hanging fills the queue
  within `max_queue` payloads, after which [webhook()](#webhookpayload)
  drops new payloads and returns -1 instead of piling up work and
  memory.
- **Retries.** A 2xx answer is a delivery. 5xx, 408, 429, timeouts and
  network errors (connection refused, DNS, TLS) are retried up to
  [max_retries](#max_retries-integer) times; any other answer
  (other 4xx, a 3xx that was not followed) fails at once, since sending
  the same body again will not change it. The wait before retry *n* is
  `retry_delay_ms * 2^(n-1)`, at most 60 seconds.
- **Batching.** With [batch_size](#batch_size-integer) above 1, payloads
  are collected and sent as one JSON array. A batch leaves when it is
  full, or [batch_timeout_ms](#batch_timeout_ms-integer) after its first
  payload, whichever comes first.
- **No ordering.** Payloads are posted concurrently; a receiver may see
  them in a different order than the script produced them, and
  retried ones arrive later still. Put a timestamp or sequence in the
  payload if order matters.

#### Statistics and logging across workers

The [statistics](#exported-statistics) are native OpenSIPS statistics
in shared memory. The dispatcher threads update them directly (the
updates are atomic), so the MI command
[webhook_status](#webhook_status), `get_statistics`,
[webhook_stats()](#webhook_stats) and
[webhook_prometheus()](#webhook_prometheus) all show the totals of every
worker, whichever process reads them.

OpenSIPS logging is not thread-safe, so the dispatcher thread never
logs. With [log_errors](#log_errors-integer) on, it queues one line per
failed attempt (at most 256 per worker; the rest are counted), and the
worker writes them to the log at WARN level at the start of its next
[webhook()](#webhookpayload), [webhook_stats()](#webhook_stats) or
[webhook_prometheus()](#webhook_prometheus) call. A worker that gets no
more traffic does not log what is still queued.

#### Parameter checks

All parameters are checked once, when the module starts. A setting that
would make every request fail stops OpenSIPS with an error instead: a
missing or non-http(s) [url](#url-string), a malformed
[headers](#headers-string) entry or
[content_type](#content_type-string), an unreadable or invalid
[tls_ca_file](#tls_ca_file-string). Out-of-range numbers are replaced
with a warning in the log (see each parameter).

### Dependencies

#### OpenSIPS Modules

The following modules must be loaded before this module:

- *None*. [webhook()](#webhookpayload) works without *tm*; load *tm*
  only to call it from a `failure_route`.

#### External Libraries or Applications

The following libraries or applications must be installed before running
OpenSIPS with this module loaded:

- *None* at run time. The HTTP client (reqwest, rustls) and its root
  certificates are compiled into the module.
- Building it needs a Rust toolchain (`cargo`); without one the
  `modules-contrib` build skips the Rust modules.

### Exported Parameters

#### url (string)

The URL, or a comma-separated list of URLs, to POST every payload to.
Each must start with `http://` or `https://` and name a host; spaces
around the commas are ignored. With more than one URL every payload is
sent to all of them (fan-out).

This parameter is required: without it, or with a URL that is not
http(s), OpenSIPS does not start.

Default value is none (must be set).

```opensips
modparam("rust_http_webhook", "url", "https://hooks.example.com/sip")
```

```opensips
# fan-out: both receivers get every payload
modparam("rust_http_webhook", "url", "http://192.0.2.10:9090/events, https://198.51.100.20/events")
```

#### max_queue (integer)

The most payloads one worker holds at a time, waiting and in flight
together, retries included (see [How it works](#how-it-works)). When it
is reached, [webhook()](#webhookpayload) drops the payload, returns -1
and increments [dropped](#dropped). Each worker has its own queue, so
the whole instance holds up to `max_queue` times the number of workers
that send webhooks.

Size it as the expected payload rate times the time a payload can stay
held: with retries that is up to `http_timeout` per attempt plus the
backoff waits. Values below 1 are replaced by 1000, with a warning.

Default value is 1000.

```opensips
modparam("rust_http_webhook", "max_queue", 5000)
```

#### http_timeout (integer)

The time, in seconds, one HTTP attempt may take: connecting, sending
the body and receiving the answer. An attempt that runs out of time
counts in [errors_timeout](#errors_timeout) and is retried like a
network error. Valid range 1-300: values below 1 are replaced by 5,
values above 300 by 300, with a warning.

Default value is 5.

```opensips
modparam("rust_http_webhook", "http_timeout", 2)
```

#### content_type (string)

The `Content-Type` header of every request. Set it when the payloads
are not JSON (with batching the body is always a JSON array; see
[batch_size](#batch_size-integer)). A value that is not a valid header
value stops the start.

Default value is `application/json`.

```opensips
modparam("rust_http_webhook", "content_type", "text/plain; charset=utf-8")
```

#### tls_ca_file (string)

A PEM file with one or more CA certificates to trust for `https://`
URLs, in addition to the built-in roots. Use it for receivers whose
certificate comes from a private CA.

The built-in roots are the Mozilla root set compiled into the module;
the system certificate store (for example `/etc/ssl/certs`) is not
read. Server certificates are always verified: there is no option to
turn verification off.

The file is read once at start; a missing file, or one with no valid
certificate in it, stops the start.

Default value is none (built-in roots only).

```opensips
modparam("rust_http_webhook", "tls_ca_file", "/etc/opensips/webhook-ca.pem")
```

#### headers (string)

Extra headers sent with every request, as `Name: value` entries
separated by `|`. Spaces around names and values are trimmed. Use it
for authentication tokens or to tag the source. An entry without `:`,
or with an invalid name or value, stops the start.

Default value is none (no extra headers).

```opensips
modparam("rust_http_webhook", "headers", "Authorization: Bearer 0123456789abcdef|X-Source: opensips")
```

#### max_retries (integer)

How many times a failed delivery to one URL is retried. Only 5xx, 408,
429, timeouts and network errors are retried; other answers fail at
once. Retries run in the background and keep the payload's place in
the [max_queue](#max_queue-integer) bound. 0 turns retries off;
negative values are replaced by 0, with a warning.

Default value is 0 (no retries).

```opensips
modparam("rust_http_webhook", "max_retries", 3)
```

#### retry_delay_ms (integer)

The wait, in milliseconds, before the first retry. It doubles for each
further retry and is capped at 60000 ms: with 1000 and
`max_retries` 3 the waits are 1, 2 and 4 seconds. Values below 100 are
replaced by 100, with a warning.

Default value is 1000.

```opensips
modparam("rust_http_webhook", "retry_delay_ms", 500)
```

#### batch_size (integer)

The number of payloads sent together in one request. 1 sends each
payload on its own, as it is. Above 1, the body is a JSON array of the
payloads: a payload that is valid JSON goes in as it is, any other
payload is added as a JSON string. Surrounding whitespace is removed
from each payload. A batch is sent when it is full or
[batch_timeout_ms](#batch_timeout_ms-integer) after its first payload.

Batching cuts the number of HTTP requests at high rates; the receiver
must accept an array. A batch is retried, delivered or failed as a
whole, and the delivery statistics count requests, not payloads (see
[Exported Statistics](#exported-statistics)). Values below 1 are
replaced by 1, with a warning.

Default value is 1 (no batching).

```opensips
modparam("rust_http_webhook", "batch_size", 20)
```

#### batch_timeout_ms (integer)

How long, in milliseconds, a partial batch waits for more payloads,
counted from its first payload. It bounds the extra delay batching
adds when traffic is low. Only used when [batch_size](#batch_size-integer)
is above 1. Values below 1 are replaced by 1, with a warning.

Default value is 100.

```opensips
modparam("rust_http_webhook", "batch_size", 20)
modparam("rust_http_webhook", "batch_timeout_ms", 250)
```

#### method_filter (string)

A comma-separated list of SIP request methods (any case) that get a
webhook. When it is set, [webhook()](#webhookpayload) called for any
other method does nothing, returns 1 and increments
[filtered](#filtered). This lets one generic `webhook()` call in the
script cover only the methods of interest.

The method checked is the request method of the message being
processed. A reply has no request method, so with a filter set every
`webhook()` call from an `onreply_route` is filtered. In a
`failure_route` the message is the original request, so its method is
checked.

Default value is none (every method gets a webhook).

```opensips
modparam("rust_http_webhook", "method_filter", "INVITE,BYE,CANCEL")
```

#### log_errors (integer)

When set to 1, every attempt that does not deliver (a non-2xx answer, a
timeout, a network error) is logged at WARN level with the URL and the
status code or error, for example
`POST to https://hooks.example.com/sip returned 503`. Retried attempts
are logged too. The lines are written by the worker on its next call
to one of the module's functions (see
[Statistics and logging across workers](#statistics-and-logging-across-workers)).

The error statistics are kept whatever this setting.

Default value is 0 (off).

```opensips
modparam("rust_http_webhook", "log_errors", 1)
```

### Exported Functions

#### webhook(payload)

Queues *payload* for delivery to every [url](#url-string) and returns
without waiting for the HTTP request.

Parameters:

- *payload* (string) - the request body, usually JSON built from
  pseudo-variables. Inside a script string, `"` is written `\"`.

Return codes:

- *1* - the payload was queued, or skipped by
  [method_filter](#method_filter-string). A return of 1 does not mean
  the receiver got it: see the delivery statistics.
- *-1* - dropped: this worker already holds
  [max_queue](#max_queue-integer) payloads. Counted in
  [dropped](#dropped).
- *-2* - error: no payload, or the worker's dispatcher could not be
  started (the reason is logged once, and the worker does not try
  again).

Since -1 is a false value in the script, an `if (!webhook(...))` test
catches drops; most scripts ignore the result.

This function can be used from REQUEST_ROUTE, FAILURE_ROUTE and
ONREPLY_ROUTE.

```opensips
modparam("rust_http_webhook", "url", "https://hooks.example.com/sip")
modparam("rust_http_webhook", "method_filter", "INVITE,BYE")

route {
    webhook("{\"method\":\"$rm\",\"call_id\":\"$ci\",\"from\":\"$fu\",\"ruri\":\"$ru\",\"ts\":$Ts}");
    exit;
}
```

```opensips
loadmodule "sipmsgops.so"
modparam("rust_http_webhook", "url", "https://hooks.example.com/sip")

route {
    if (is_method("INVITE")) {
        t_on_failure("call_failed");
        t_relay();
        exit;
    }
}

failure_route[call_failed] {
    if (!webhook("{\"event\":\"call_failed\",\"call_id\":\"$ci\",\"code\":\"$T_reply_code\"}"))
        xlog("L_WARN", "webhook dropped for $ci\n");
}
```

#### webhook_stats()

Stores the module statistics, the totals of every worker, as a JSON
object in `$var(webhook_stats)`. The object has one numeric field per
[statistic](#exported-statistics):

```json
{"sent":20,"delivered":20,"failed":0,"dropped":0,"retried":0,"retry_exhausted":0,"errors_4xx":0,"errors_5xx":0,"errors_timeout":0,"filtered":5,"queue_depth":0}
```

Return codes:

- *1* - `$var(webhook_stats)` is set.
- *-2* - the variable could not be set.

This function can be used from REQUEST_ROUTE, FAILURE_ROUTE and
ONREPLY_ROUTE.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_http_webhook", "url", "https://hooks.example.com/sip")

route {
    if (is_method("OPTIONS") && $rU == "webhook-stats") {
        webhook_stats();
        xlog("L_INFO", "webhook stats: $var(webhook_stats)\n");
        sl_send_reply(200, "OK");
        exit;
    }
}
```

#### webhook_prometheus()

Stores the module statistics, the totals of every worker, in the
Prometheus text format in `$var(webhook_prom)`: a `# TYPE` line and a
value line per statistic, named `opensips_webhook_<statistic>`.
[queue_depth](#queue_depth) is a gauge, the rest are counters.

```text
# TYPE opensips_webhook_sent counter
opensips_webhook_sent 20
# TYPE opensips_webhook_delivered counter
opensips_webhook_delivered 20
...
# TYPE opensips_webhook_queue_depth gauge
opensips_webhook_queue_depth 0
```

Return codes:

- *1* - `$var(webhook_prom)` is set.
- *-2* - the variable could not be set.

This function can be used from REQUEST_ROUTE, FAILURE_ROUTE and
ONREPLY_ROUTE.

```opensips
loadmodule "sipmsgops.so"
modparam("rust_http_webhook", "url", "https://hooks.example.com/sip")

route {
    if (is_method("OPTIONS") && $rU == "webhook-metrics") {
        webhook_prometheus();
        xlog("L_INFO", "$var(webhook_prom)\n");
        sl_send_reply(200, "OK");
        exit;
    }
}
```

### Exported MI Functions

#### webhook_status

Returns the module statistics, the totals of every worker. It takes no
parameters. The same values are available through `get_statistics`
(see [Exported Statistics](#exported-statistics)).

```bash
opensips-cli -x mi webhook_status
```

```json
{
    "sent": 20,
    "delivered": 20,
    "failed": 0,
    "dropped": 0,
    "retried": 0,
    "retry_exhausted": 0,
    "errors_4xx": 0,
    "errors_5xx": 0,
    "errors_timeout": 0,
    "filtered": 5,
    "queue_depth": 0
}
```

### Exported Statistics

All statistics are native OpenSIPS statistics in shared memory, summed
over every worker. Read them with

```bash
opensips-cli -x mi get_statistics rust_http_webhook:
```

or through [webhook_status](#webhook_status),
[webhook_stats()](#webhook_stats) and
[webhook_prometheus()](#webhook_prometheus). All but
[queue_depth](#queue_depth) are counters and can be reset with
`reset_statistics`.

Some count payloads and some count deliveries, a delivery being one
request to one URL. Without batching and with a single URL a payload
is one delivery; with N URLs it is N deliveries; with batching one
delivery carries a whole batch.

#### sent

Counter: payloads [webhook()](#webhookpayload) queued.

#### delivered

Counter: deliveries a URL answered with 2xx, retries included.

#### failed

Counter: deliveries that never got a 2xx: a non-retried answer, or
the last attempt when the retries ran out (or none were configured).

#### dropped

Counter: payloads [webhook()](#webhookpayload) refused because the
worker already held [max_queue](#max_queue-integer) payloads.

#### retried

Counter: retry attempts scheduled.

#### retry_exhausted

Counter: failed deliveries that used every configured retry. Always 0
when [max_retries](#max_retries-integer) is 0.

#### errors_4xx

Counter: attempts answered with a 4xx status.

#### errors_5xx

Counter: attempts answered with a 5xx status.

#### errors_timeout

Counter: attempts that got no HTTP answer: timeouts and network errors
(connection refused, DNS failure, TLS failure such as an untrusted
certificate).

#### filtered

Counter: [webhook()](#webhookpayload) calls skipped by
[method_filter](#method_filter-string).

#### queue_depth

Gauge: payloads held now by all workers, waiting and in flight. It
stays near 0 while the receivers keep up; a value climbing towards
`max_queue` times the number of workers means an endpoint is slow or
down and drops are close. Not reset by `reset_statistics`.

### Exported Pseudo-Variables

The module defines no pseudo-variables of its own. Two functions set
script variables:

- `$var(webhook_stats)` - set by [webhook_stats()](#webhook_stats).
- `$var(webhook_prom)` - set by [webhook_prometheus()](#webhook_prometheus).

### Limitations

- **Best effort, in memory.** Payloads still queued or being retried
  when OpenSIPS stops are lost, and nothing is written to disk.
- **No ordering** between payloads, not even to the same URL.
- **Per-worker queues.** [max_queue](#max_queue-integer) applies to
  each worker separately; one busy worker can drop while others have
  room.
- **POST only**, with the same headers and content type for every URL.
  HTTP redirects are followed by the HTTP client; a 3xx it does not
  follow counts as a failure, not retried.
- **Errors are logged late.** [log_errors](#log_errors-integer) lines
  appear on the worker's next call into the module, at most 256 at a
  time per worker; beyond that only their number is logged.
- **TLS trust** is the built-in Mozilla roots plus
  [tls_ca_file](#tls_ca_file-string); the system store is not used and
  verification cannot be disabled. Client certificates are not
  supported.
- **Proxies.** The HTTP client uses the standard `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` variables if they are set in
  OpenSIPS's environment.

### Changes from earlier versions

- [webhook()](#webhookpayload) now returns **-1** when it drops a
  payload because the queue is full; it used to return 1. It no longer
  logs a warning per drop: watch [dropped](#dropped) instead.
- [max_queue](#max_queue-integer) is now enforced and counts payloads
  in flight and being retried, not only waiting ones. Before, every
  payload was handed to its own task at once, so the queue never filled
  and a dead endpoint built up unbounded work. Expect drops where there
  were none: raise `max_queue` if needed.
- Only 5xx, 408, 429, timeouts and network errors are retried; other
  4xx answers fail at once (before, every non-2xx was retried). The
  backoff is now capped at 60 s.
- [failed](#failed), [retried](#retried),
  [retry_exhausted](#retry_exhausted) and the `errors_*` counters were
  never incremented; they now are. New statistics:
  [delivered](#delivered), [errors_4xx](#errors_4xx),
  [errors_5xx](#errors_5xx) and [errors_timeout](#errors_timeout) as
  native statistics, and a live [queue_depth](#queue_depth). The
  counters are per delivery (payload or batch x URL), not per payload.
- [webhook_stats()](#webhook_stats) and
  [webhook_prometheus()](#webhook_prometheus) report the totals of all
  workers instead of the calling worker's, and include every statistic.
- Prometheus metric names changed from `rust_http_webhook_<name>` to
  `opensips_webhook_<name>`, and the `# HELP` lines are gone.
- [webhook_status](#webhook_status) now lists every statistic,
  including `delivered`, the `errors_*` counters and `queue_depth`.
- [tls_ca_file](#tls_ca_file-string) used to be logged and ignored; its
  certificates are now trusted, and a bad file stops the start.
- [log_errors](#log_errors-integer) used to log nothing; failed attempts
  are now logged (by the worker, on its next call).
- [batch_timeout_ms](#batch_timeout_ms-integer) now counts from a
  batch's first payload instead of a free-running timer.
- Parameters are checked at start: a non-http(s) URL, a header entry
  without `:` or with invalid characters, or a bad `content_type` now
  stops OpenSIPS instead of being skipped or failing each request.
  [max_queue](#max_queue-integer) below 1 now means 1000 (it was
  clamped to 1), and [http_timeout](#http_timeout-integer) is capped at
  300.
- The dispatcher is one background thread per worker, started on the
  worker's first call into the module, instead of a multi-threaded
  runtime started in every process at child init.
