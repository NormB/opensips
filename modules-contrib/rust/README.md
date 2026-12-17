# rust

The `rust` module (`rust.so`) runs SIP handlers written in Rust: a few
built-in functions (per-caller rate limiting, a routing cache, a pooled
HTTP client, a shared counter) and `rust_exec()`, which calls handlers
from a Rust library you build and load at startup. This directory also
holds the SDK and the shared code every Rust module of OpenSIPS is built
on.

**Contents**

- [Admin Guide](#admin-guide): what `rust.so` exports
  - [Overview](#overview) · [Dependencies](#dependencies) ·
    [Parameters](#exported-parameters) · [Functions](#exported-functions) ·
    [Async functions](#exported-asynchronous-functions) ·
    [Script variables](#script-variables) · [Limitations](#limitations) ·
    [Changes from earlier versions](#changes-from-earlier-versions)
- [Writing Rust handlers](#writing-rust-handlers): `rust_exec()` scripts
- [Building](#building)
- [Architecture](#architecture): SDK, C shim, panics, the process model
- [Writing a new Rust module](#writing-a-new-rust-module)
- [Testing](#testing)
- [Service modules](#service-modules)

What is where:

| Path | Contents |
|---|---|
| `src/`, `rust.c` | `rust.so` itself (cargo package `opensips-mod-rust`) |
| `sdk/` | `opensips-rs`, the SDK: bindings, C shim, safe wrappers, `ShmTable` |
| `common/` | `rust-common`: building blocks for the service modules (HTTP, MI, statistics, reload, CIDR/glob matching, README drift check) |
| `build-utils/` | `opensips-build`: build-script helpers (locating the source tree, version and flag extraction) |
| `examples/` | sample cfgs and `user-script/`, a reference handler library for `rust_exec()` |
| `tests/` | `lib.sh` test harness, `smoke.sh`, `docs_examples.sh`, `build_skip.sh`, SIPp scenarios |

The Cargo workspace root is `modules-contrib/Cargo.toml`; all Rust modules
share `modules-contrib/target/`.

## Admin Guide

### Overview

`rust.so` has two parts.

**Built-in functions.** [check_rate()](#check_rate) limits requests per
source IP, [cache_lookup()](#cache_lookup) / [cache_save()](#cache_save)
keep a `$rU` → `$du` routing cache, [http_query()](#http_queryurl) does
an HTTP GET over a persistent connection pool, and
[counter_inc()](#counter_inc) increments a counter shared by all
processes. They are small and serve as working examples of the patterns
the SDK supports.

**Runtime handlers.** [rust_exec()](#rust_execfunction-param) calls a
function by name from a shared library named by
[script_name](#script_name-string), the way `python_exec()` or
`lua_exec()` call into a script. The library is a normal Rust crate built
against the SDK (see [Writing Rust handlers](#writing-rust-handlers)).
Inside `async()`, `rust_exec()` can hand a file descriptor to the
OpenSIPS reactor and free the worker until the reply arrives.

**Worker model and state.** OpenSIPS workers are separate processes forked
from the main one. What a Rust function keeps in a `static` or
`thread_local!` after the fork belongs to one worker only. So the rate
windows, the routing cache and the counter of `counter_inc()` live in
shared memory, allocated in `mod_init` before the fork: every worker
counts against the same window, finds the routes the others saved and
increments the same counter. The rate and cache tables are SDK
`ShmTable`s, sized by [rate_table_size](#rate_table_size-integer) and
[cache_size](#cache_size-integer). The service modules keep all
their state in shared memory (see [Architecture](#architecture)).

Every function exported to OpenSIPS catches Rust panics at the FFI
boundary: a panic returns `-1` to the script instead of taking the
process down.

### Dependencies

#### OpenSIPS Modules

- **sl** and **signaling**: [check_rate()](#check_rate) replies `429`
  with `sl_send_reply`.
- **tm**: needed for `async(rust_exec(...))`.
- Any module whose functions your handlers call through `msg.call()`
  (for example **textops** for `append_hf`).

#### External Libraries or Applications

None at run time: the Rust code, including the HTTP client, is linked
into `rust.so`. The HTTP client of `http_query()` uses the system OpenSSL
(`libssl`, `libcrypto`). For the build requirements see
[Building](#building).

### Exported Parameters

#### max_rate (integer)

Requests allowed per source IP within one
[window_seconds](#window_seconds-integer) window, counted by
[check_rate()](#check_rate), all workers together. A value of 0 or
less uses the default.

Default value is `100`.

```opensips
modparam("rust", "max_rate", 50)
```

#### window_seconds (integer)

Length, in seconds, of the rate-limiting window. A caller's window starts
with its first request and restarts with the first request after it
expires. The monotonic clock is used, so clock changes do not affect it.
A value of 0 or less uses the default.

Default value is `60`.

```opensips
modparam("rust", "window_seconds", 10)
```

#### cache_ttl (integer)

Lifetime, in seconds, of an entry of the routing cache
([cache_save()](#cache_save)). An expired entry is dropped when it is
next looked up, or when the cache is full and room is needed. A value of 0 or less uses the default.

Default value is `300`.

```opensips
modparam("rust", "cache_ttl", 600)
```

#### rate_table_size (integer)

How many source IPs [check_rate()](#check_rate) can track at once, in
one table in shared memory. When it is full, IPs whose window is over
are dropped to make room; a new IP that still finds no room is not
counted and its request is allowed (logged at DBG). An IP longer than
64 bytes is never counted. A value of 0 or less uses the default.

Each entry takes about 100 bytes of shared memory.

Default value is `10000`.

```opensips
modparam("rust", "rate_table_size", 50000)
```

#### cache_size (integer)

How many routes the routing cache holds, in one table in shared memory.
When it is full, expired routes are dropped to make room; if none has
expired, [cache_save()](#cache_save) fails. A `$rU` longer than 128
bytes or a `$du` longer than 256 bytes is not cached. A value of 0 or
less uses the default.

Each entry takes about 420 bytes of shared memory.

Default value is `4096`.

```opensips
modparam("rust", "cache_size", 20000)
```

#### http_timeout (integer)

Timeout, in seconds, of a whole [http_query()](#http_queryurl) request:
connecting, TLS, sending and reading the reply. It applies to
`http_query()` only, not to `rust_exec()` handlers. A value of 0 or less
uses the default.

Default value is `2`.

```opensips
modparam("rust", "http_timeout", 5)
```

#### pool_size (integer)

Idle connections per host that the [http_query()](#http_queryurl) client
keeps open for reuse; an idle connection is closed after 90 seconds. Each
process builds its own client when it starts. A value of 0 or less uses
the default.

Default value is `4`.

```opensips
modparam("rust", "pool_size", 8)
```

#### script_name (string)

Path of the shared library (`.so`) whose functions
[rust_exec()](#rust_execfunction-param) calls. It is loaded once at
startup with `dlopen(RTLD_NOW | RTLD_LOCAL)`: every symbol it needs must
resolve then (a missing one stops OpenSIPS at startup, not at the first
call), and its own symbols stay private to it. If the library cannot be
loaded, OpenSIPS does not start.

Without it, `rust_exec()` logs an error and returns `-1`; the other
functions work as usual.

Default value is unset (no library).

```opensips
modparam("rust", "script_name", "/usr/local/lib64/opensips/scripts/libmy_opensips_handler.so")
```

### Exported Functions

All functions return `1` on success and `-1` on failure, unless stated
otherwise.

#### check_rate()

Counts the request against its source IP (`$si`) and checks it against
[max_rate](#max_rate-integer) per [window_seconds](#window_seconds-integer).

Return codes:

- `1`: under the limit. Also returned when the source IP cannot be
  determined (the request is allowed).
- `-1`: over the limit. A `429 Rate Limited` reply has already been sent
  with `sl_send_reply`; the script should `exit`.

The window of a source IP is shared by every worker: `max_rate` is the
limit for the whole server. The window is fixed: it starts with the first
request of an IP and ends `window_seconds` later. See
[rate_table_size](#rate_table_size-integer) for what happens when the
table is full.

This function can be used from REQUEST_ROUTE and FAILURE_ROUTE.

```opensips
modparam("rust", "max_rate", 20)
modparam("rust", "window_seconds", 1)

route {
    if (!check_rate()) {
        # 429 already sent
        exit;
    }
    sl_send_reply(200, "OK");
}
```

#### cache_lookup()

Looks up the R-URI user (`$rU`) in the routing cache, which every worker
shares. On a hit it
sets `$du` to the cached destination.

Return codes:

- `1`: hit, `$du` set.
- `-1`: miss, expired entry, empty `$rU`, or `$du` could not be set.

This function can be used from REQUEST_ROUTE.

```opensips
route {
    if (cache_lookup()) {
        xlog("L_DBG", "cached route for $rU: $du\n");
        t_relay();
        exit;
    }
    $du = "sip:192.0.2.10:5060";
    t_relay();
}
```

#### cache_save()

Stores the current `$du` under the R-URI user (`$rU`) in the routing
cache, replacing any earlier entry; every worker sees it at once. The
entry expires after [cache_ttl](#cache_ttl-integer) seconds.

(It is not called `cache_store()`: the OpenSIPS core has a cachedb
function of that name, which a script call would always reach.)

Return codes:

- `1`: stored.
- `-1`: `$rU` or `$du` is empty, `$rU` is longer than 128 bytes, `$du`
  is longer than 256 bytes, or the cache is full of unexpired routes
  (see [cache_size](#cache_size-integer)); the reason is logged.

This function can be used from REQUEST_ROUTE.

```opensips
route {
    if (cache_lookup()) {
        t_relay();
        exit;
    }
    $du = "sip:198.51.100.20:5060";
    cache_save();
    t_relay();
}
```

#### http_query(url)

Sends an HTTP GET to `url` through the worker's connection pool and
stores the reply in `$var(http_result)` (body) and `$var(http_status)`
(status code). `http` and `https` URLs work.

The call **blocks the worker** until the reply arrives or
[http_timeout](#http_timeout-integer) expires. For calls that must not
block, use `async(rust_exec(...))` with an async handler (see
[Exported Asynchronous Functions](#exported-asynchronous-functions)).

Parameters:

- `url` (string, variables allowed): the URL to fetch.

Return codes:

- `1`: a reply was received, **whatever its status**: test
  `$var(http_status)` for the HTTP result.
- `-1`: empty URL, connection or TLS failure, timeout, or the body could
  not be read. On failure the two variables are not set.

This function can be used from REQUEST_ROUTE.

```opensips
modparam("rust", "http_timeout", 1)

route {
    if (!http_query("http://127.0.0.1:8080/route?user=$rU")) {
        sl_send_reply(503, "Routing Service Unavailable");
        exit;
    }
    if ($var(http_status) != "200") {
        sl_send_reply(404, "Not Found");
        exit;
    }
    $du = $var(http_result);
    t_relay();
}
```

#### counter_inc()

Atomically increments a counter shared by all OpenSIPS processes and
stores the new value in `$var(shared_count)`. The counter is a 64-bit
atomic in shared memory, allocated at startup, so no increment from any
worker is lost. It starts at 0 and is not persisted.

Return codes:

- `1`: incremented.
- `-1`: the counter could not be allocated at startup, or
  `$var(shared_count)` could not be set.

This function can be used from REQUEST_ROUTE and ONREPLY_ROUTE.

```opensips
route {
    counter_inc();
    xlog("L_INFO", "request number $var(shared_count)\n");
}
```

#### rust_exec(function, [param])

Calls `function` in the library loaded by
[script_name](#script_name-string). The function is looked up by symbol
name on first use (then cached per worker) and runs in the calling
worker.

Parameters:

- `function` (string): the symbol name of a handler declared with
  `opensips_handler!` in the library.
- `param` (string, optional, variables allowed): passed to the handler
  as `Some(&str)`; absent, the handler sees `None`.

Return codes:

- the handler's own return value (by convention `1` success, `-1`
  failure; like any function, `0` stops the script);
- `-1` if no library is loaded, `function` is empty or not in the
  library, `param` is not valid UTF-8, or the handler panicked (the
  panic message is logged).

This function can be used from REQUEST_ROUTE, FAILURE_ROUTE and
ONREPLY_ROUTE.

```opensips
loadmodule "textops.so"
modparam("rust", "script_name", "/usr/local/lib64/opensips/scripts/libmy_opensips_handler.so")

route {
    rust_exec("hello_world");
    rust_exec("greet", "howdy");

    if (!rust_exec("caller_screening")) {
        sl_send_reply(403, "Forbidden");
        exit;
    }

    # results come back in script variables
    $var(input) = "uppercase:$rU";
    rust_exec("variable_exchange");
    xlog("L_INFO", "rust says $var(output)\n");

    rust_exec("append_custom_header", "edge-1");
}
```

### Exported Asynchronous Functions

#### rust_exec(function, [param])

The same function used inside `async()`. The module first looks for a
symbol named `async_<function>` (declared with `opensips_async_handler!`):

| The library has | Inside `async(rust_exec("f"), r)` |
|---|---|
| `async_f` | `async_f` runs; it may give the reactor a file descriptor and return, freeing the worker. When the descriptor is readable its resume callback runs, then route `r`. |
| only `f` | `f` runs synchronously, then route `r` runs at once. |
| neither | `-1`, function not found. |

Parameters and return codes are as for the synchronous
[rust_exec()](#rust_execfunction-param). In the resume route `$rc` holds
the result. Only `$avp` variables (and changes to the message) reach the
resume route; `$var` values set by the handler do not, so async handlers
return their results in AVPs.

```opensips
modparam("rust", "script_name", "/usr/local/lib64/opensips/scripts/libmy_opensips_handler.so")

route {
    async(rust_exec("http_query", "http://127.0.0.1:8080/lookup/$rU"), lookup_done);
    exit;
}

route[lookup_done] {
    if ($avp(http_status) != 200) {
        xlog("L_ERR", "lookup failed: $avp(http_error)\n");
        sl_send_reply(503, "Service Unavailable");
        exit;
    }
    xlog("L_INFO", "lookup took $avp(http_time_ms) ms\n");
    sl_send_reply(200, "OK");
}
```

### Exported MI Functions

`rust.so` exports no MI functions.

### Exported Statistics

`rust.so` exports no statistics. The service modules do; read them with
`opensips-cli -x mi get_statistics <module>:`.

### Script Variables

Set by the built-in functions:

| Variable | Set by | Value |
|---|---|---|
| `$du` | `cache_lookup()` on a hit | the cached destination URI |
| `$var(http_result)` | `http_query()` on success | the reply body |
| `$var(http_status)` | `http_query()` on success | the HTTP status code, as a string |
| `$var(shared_count)` | `counter_inc()` | the counter after the increment (integer; wraps past 2^31 - 1) |

Handlers called by `rust_exec()` set whatever variables they choose; see
the handler index in [Writing Rust handlers](#writing-rust-handlers).

### Limitations

- `http_query()` blocks the worker for up to `http_timeout` seconds.
- The library of `script_name` is loaded once at startup; replacing it
  needs a restart. It must be built against the same OpenSIPS source tree
  (and SDK) as `rust.so`.
- A panic message is written to OpenSIPS's standard error, not to the
  OpenSIPS log; run with `-F`/`stderror_enabled` to see it.

### Changes from earlier versions

- The module now lives in `modules-contrib/rust` (it was `modules/rust`)
  and is built with `make modules=modules-contrib/rust modules-contrib`.
  Without a Rust toolchain the build skips it with a notice instead of
  failing. It is not part of the deb/rpm contrib packages.
- The function names are `check_rate()`, `cache_lookup()`,
  `cache_save()`, `http_query()` and `counter_inc()`. The old
  documentation (and the sample cfgs in `examples/`) called them
  `rust_check_rate()`, `rust_cache_lookup()`, … — those names never
  existed and do not load.
- `cache_store()` is now `cache_save()`. Under its old name it could not
  be called at all: the core's cachedb `cache_store()` took precedence.
- `check_rate()` and the routing cache are shared by every worker. They
  used to be per worker, so a source spread over N workers could send
  about `max_rate × N` requests per window, and a route saved in one
  worker was not found by the others. New parameters
  [rate_table_size](#rate_table_size-integer) and
  [cache_size](#cache_size-integer) size the shared tables.
- The sample configs in `examples/` use the real function names and are
  checked with `opensips -C` by `tests/e2e.sh`.
- `async(rust_exec(...))` no longer crashes the worker on resume.
- Integer AVPs set from Rust (`set_pv_int()`) are now integers; they used
  to read back as empty strings.
- The example async handler (`async_http_query`) returns its results in
  `$avp(http_status)`, `$avp(http_body)`, `$avp(http_error)`,
  `$avp(http_time_ms)`, `$avp(http_json)` and `$avp(http_hdr)` instead of
  `$var(...)`, which does not reach a resume route.
- A plain `cargo build` now builds against the OpenSIPS tree that
  contains the crate, not `/usr/local/src/opensips`.

## Writing Rust handlers

A handler library is a Rust crate of type `cdylib` that depends on the
SDK. [examples/user-script](examples/user-script/src/lib.rs) is a
complete, commented one; copy it to start.

**1. Cargo.toml.** Inside this source tree, add the crate to the
workspace in `modules-contrib/Cargo.toml` (as `examples/user-script` is)
or depend on the SDK by path:

```toml
[package]
name = "my-opensips-handler"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
opensips-rs = { path = "/usr/local/src/opensips/modules-contrib/rust/sdk" }
```

The SDK's build script generates bindings from the OpenSIPS tree that
contains it (or from `OPENSIPS_SRC_DIR`), so build the library against the
same tree, at the same revision, as the running OpenSIPS.

**2. Handlers.**

```rust
use opensips_rs::prelude::*;
use opensips_rs::CallArg::{Int, Str};

// rust_exec("hello_world")
opensips_handler!(hello_world, |msg| {
    opensips_log!(INFO, "my-handler", "{} from {}",
        msg.method().unwrap_or("?"), msg.source_ip());
    1
});

// rust_exec("tag_request", "premium"): param is Option<&str>
opensips_handler!(tag_request, |msg, param| {
    match msg.set_pv("$var(tag)", param.unwrap_or("default")) {
        Ok(()) => 1,
        Err(e) => {
            opensips_log!(ERR, "my-handler", "set_pv failed: {}", e);
            -1
        }
    }
});

// call another module's function (here sl_send_reply, from sl)
opensips_handler!(reject, |msg| {
    match msg.call("sl_send_reply", &[Int(403), Str("Forbidden")]) {
        Ok(_) => 1,
        Err(_) => -1,
    }
});
```

**3. Build and load.**

```bash
cd modules-contrib
cargo build --release -p my-opensips-handler
# -> modules-contrib/target/release/libmy_opensips_handler.so
```

```text
modparam("rust", "script_name", "/path/to/libmy_opensips_handler.so")
```

Check the exported names with `nm -D --defined-only libmy_opensips_handler.so`.

### The handler ABI

`opensips_handler!(name, ...)` emits a `#[no_mangle] extern "C"` function
with the signature `rust_exec()` expects, wraps the body in
`catch_unwind`, and turns the raw arguments into a `SipMessage` and an
`Option<&str>`:

```text
extern "C" fn(msg: *mut c_void, param: *const c_char, param_len: c_int) -> c_int
```

`param` is not NUL-terminated (use `param_len`); it is NULL when the
script passed no parameter. A parameter that is not valid UTF-8 reaches
the handler as `None`. `opensips_async_handler!` adds the `async_ctx`:

```text
extern "C" fn(msg: *mut c_void, ctx: *mut c_void, param: *const c_char, param_len: c_int) -> c_int
```

### The `SipMessage` API

| Method | Returns |
|---|---|
| `method()`, `ruri()`, `status()` | `Option<&str>` |
| `status_code()` | `Option<u32>` (replies) |
| `source_ip()`, `source_port()` | `String`, `u16` |
| `is_request()`, `is_reply()` | `bool` |
| `flags()`, `set_flag(n)` | message flags |
| `header("Name")` | `Option<&str>`, case-insensitive |
| `header_iter()` | `(name, body)` pairs |
| `pv("$var(x) $rU")` | `Option<String>`, any PV format string |
| `pv_get("$avp(x)")` | `Option<PvValue>` (`Int`, `Str`, `Bool`, `Null`) |
| `set_pv(spec, &str)`, `set_pv_int(spec, i32)` | `Result<(), Error>` |
| `call(func, &[CallArg])`, `call_str(func, &[&str])` | `Result<i32, Error>`: run another module's script function |

`$var` lives for one script run; `$avp` lives for the transaction and is
the way to pass values into `failure_route`, `onreply_route` or an async
resume route.

### State in handlers

A `static` or `thread_local!` in the library is per worker, created after
the fork (the library is loaded before it). That suits caches and
per-worker counters; for values every worker must see, use
`opensips_rs::shm::SharedAtomicCounter` or `opensips_rs::shm_table::ShmTable`,
created before the fork. A library loaded by `rust_exec()` has no
`mod_init`, so create them lazily only if a per-worker copy is acceptable;
otherwise write a module (see [Writing a new Rust module](#writing-a-new-rust-module)).

### Async handlers

Inside `async()`, `rust_exec("f")` calls `async_f` if the library has it.
An async handler starts non-blocking I/O and tells the core what to wait
for through `ctx` (an `AsyncContext`):

| Call | Meaning |
|---|---|
| `ctx.set_fd(fd)` | the descriptor the reactor watches |
| `ctx.set_resume_named(cb, c"cb")` / `ctx.set_resume(cb)` | the callback run when `fd` is readable |
| `ctx.set_resume_param(ptr)` | state handed to the callback |
| `ctx.set_timeout(secs)` | give up after `secs` |
| `ctx.done_sync()` | finished at once; run the resume route now |
| `ctx.no_io()` | nothing asynchronous; continue the script synchronously |
| `ctx.no_fd()` | started, but with no descriptor; the module triggers the resume |

The resume callback has the signature
`unsafe extern "C" fn(fd: i32, msg: *mut sys::sip_msg, param: *mut c_void) -> i32`
and returns `async_ctx::ASYNC_DONE` (finished), `ASYNC_DONE_CLOSE_FD`
(finished, close `fd`), `ASYNC_CONTINUE` (keep waiting) or
`ASYNC_CHANGE_FD`. Because `async()` resumes in the same worker, the
state can be a `Box` passed with `Box::into_raw()` and taken back with
`Box::from_raw()` in the callback.

The callback is not wrapped by the macro: wrap its body in
`opensips_rs::ffi::catch_unwind_ffi_mut(|| { ... })` yourself (a panic
then returns `-1`, `ASYNC_DONE`), because a panic escaping an
`extern "C"` function aborts the process.

`async_http_query` in the example library is a complete async handler: a
non-blocking HTTP/1.0 GET whose results arrive as
`$avp(http_status)`, `$avp(http_body)` (first 3800 bytes),
`$avp(http_error)`, `$avp(http_time_ms)`, `$avp(http_json)` (status,
URL, headers and body as one JSON object) and one `$avp(http_hdr)` per
response header.

### The example handlers

`examples/user-script/src/lib.rs` (crate `my-opensips-handler`); each
handler's comment block shows its use and the variables it sets.

| Handler | Shows |
|---|---|
| `hello_world`, `greet` | the macro, the optional parameter |
| `log_user_agent`, `request_logger` | header access and iteration |
| `append_custom_header` | `msg.call_str("append_hf", ...)` (needs textops) |
| `route_by_header` | `X-Route-To` header → `$du` |
| `caller_screening` | per-worker IP blocklist |
| `number_portability` | per-worker cache with TTL |
| `rate_limit_by_ua` | per-worker rate limit keyed by User-Agent |
| `set_routing_flags` | message flags and `$var` results |
| `reply_handler` | reply classification by status code |
| `variable_exchange` | `$var(input)` in, `$var(output)`/`$var(rc)` out |
| `call_counter` | per-worker named counters |
| `shared_counter` | calls the module's counter through `msg.call_str()` |
| `pv_manipulation`, `avp_operations`, `pv_edge_cases` | PV and AVP reads, writes, stacking, missing values |
| `http_query` / `async_http_query` | blocking (std `TcpStream`, `$var` results) and async (`$avp` results) HTTP GET, `http://` only |
| `json_parse` | `serde_json` on `$var(json_input)` |

`examples/scripting.cfg`, `basic.cfg` and `async.cfg` are fuller sample
configurations; note that they still use the old `rust_check_rate()`-style
names (see [Changes from earlier versions](#changes-from-earlier-versions)),
so rename those calls before using them.

## Building

**Requirements:**

- the OpenSIPS source tree, built (`make all`): the build reads its
  headers and runs `make -n -B` in it to learn the compile flags;
- a Rust toolchain (`cargo`, `rustc` 1.82 or newer), e.g. from rustup;
- `clang` and `libclang-dev` (for bindgen), a C compiler;
- `pkg-config` and `libssl-dev` (the `http_query()` HTTP client);
- network access to crates.io on the first build (or a vendored/
  pre-fetched cargo registry).

**Build and install**, from the top of the source tree:

```bash
make modules=modules-contrib/rust modules-contrib
make modules=modules-contrib/rust install-modules-all
```

The module Makefile runs `cargo build --release --lib -p opensips-mod-rust`
in `modules-contrib/` with `OPENSIPS_SRC_DIR` set to the tree, then links
the static library into `rust.so` with `--whole-archive` (`rust.c` is an
empty stub that only satisfies the OpenSIPS build; the `exports` symbol is
defined in Rust). The same applies to every `rust_*` module:
`make modules="modules-contrib/rust modules-contrib/rust_acl ..." modules-contrib`.
`make modules-contrib` with no selector builds all contrib modules.

**Without a Rust toolchain** (no `cargo` in `PATH`), each Rust module's
Makefile prints `[skip] <module>.so — Rust toolchain (cargo) not found`
and the rest of the contrib build goes on; `tests/build_skip.sh` checks
this. The deb and rpm packages leave the Rust modules out, because they
fetch crates at build time.

**Version matching.** OpenSIPS refuses a module whose version string,
compile flags or source revision differ from its own. The build takes all
three from the tree it builds against, so rebuild the Rust modules (and
any `rust_exec()` library) whenever OpenSIPS is rebuilt from a different
revision or with different options. `OPENSIPS_SRC_DIR` overrides the
tree, for building against another checkout.

**Troubleshooting:**

| Symptom | Cause |
|---|---|
| `module version mismatch`, `module compile flags mismatch` or `module ... revision mismatch` at startup | built against another tree, revision or set of build options: rebuild |
| bindgen: `Unable to find libclang` | install `clang` and `libclang-dev` |
| `no OpenSIPS source tree encloses ...; set OPENSIPS_SRC_DIR` | the crate is not inside an OpenSIPS tree; set `OPENSIPS_SRC_DIR` to one (it must contain `Makefile.defs`) |
| `No cc line found in make -n -B output` | the tree is not configured/built; run `make all` first |
| `openssl-sys` fails | install `pkg-config` and `libssl-dev` |
| `rust_exec: function "x" not found` | the symbol is missing: declare it with `opensips_handler!`, check `nm -D` |

## Architecture

### Two crates, one shim

- **`opensips-rs` (`sdk/`)**: the SDK every Rust module and handler library
  depends on. Its `build.rs` locates the OpenSIPS tree (via
  `build-utils`), extracts the `-D` flags OpenSIPS is compiled with from
  `make -n -B`, generates bindings with bindgen for the structures a
  module needs (`module_exports`, `cmd_export_t`, `param_export_t`,
  MI and statistics types, `async_ctx`, ...), probes the exact version
  string and compile flags, and compiles `shim.c`. On top of that it
  offers safe types: `SipMessage`, PV access, `CallArg`/`call()`,
  `Integer`/`ModString` modparams, `AsyncContext`, dialog API wrappers,
  `SharedAtomicCounter`, `ShmTable`, and the `opensips_log!`,
  `opensips_handler!`, `opensips_async_handler!` and `cstr_lit!` macros.
- **The modules** (`opensips-mod-rust` in `src/`, and the `rust_*`
  modules): application logic plus their `exports` table.
- **`rust-common` (`common/`)**: pieces shared by the service modules:
  HTTP pool (rustls), fire-and-forget HTTP dispatch, file reload, MI
  response builders, native statistics, dialog tracking, events,
  clusterer glue, CIDR and glob matching, and the README drift check.

**The C shim.** Much of the OpenSIPS API cannot be called from Rust
directly: variadic logging macros, `static inline` helpers, allocator
macros whose expansion depends on build options, and `struct sip_msg`,
which is large and changes between versions. `sdk/shim.c` wraps these as
plain C functions (`opensips_rs_log()`, `opensips_rs_shm_malloc()`,
`opensips_rs_msg_method()`, the dialog API loader, statistics and MI
helpers, ...), compiled with OpenSIPS's own flags. Rust treats `sip_msg`
as opaque and reaches its fields only through these accessors, so
layout changes stay on the C side.

**The exports table.** Each module defines
`#[no_mangle] pub static exports: module_exports` in Rust, with
NULL-terminated static arrays of commands, async commands, parameters,
MI commands and statistics, and lifecycle callbacks (`mod_init`,
`child_init`, `destroy`). `src/lib.rs` is the smallest complete example.

### Panic safety

A Rust panic unwinding into C is undefined behavior. Every function the
core calls goes through `opensips_rs::ffi::catch_unwind_ffi_mut()` (or the
handler macros, which use it): a panic is caught, its message is written
to standard error, and `-1` is returned. `rust_exec()` adds a second
`catch_unwind` around the handler. Resume callbacks you write yourself
need the same wrapper.

### The process model and shared state

OpenSIPS forks its workers after `mod_init`. Rust `static`s, `OnceLock`s
and `thread_local!`s set after the fork are therefore **per process**:
a value written in one worker is invisible to the other workers and to
the MI process, and an MI command that changes such state reaches only
the MI process. Memory allocated before the fork is copied, not shared.

So state that every process must see goes into OpenSIPS shared memory,
created in `mod_init`:

- `opensips_rs::shm::SharedAtomicCounter`: one 64-bit atomic
  (`counter_inc()` uses it).
- `opensips_rs::shm_table::ShmTable<V, K>` (`sdk/src/shm_table.rs`): a
  fixed-capacity hash table in shared memory with byte-string keys of up
  to `K` bytes and `Copy` values (no pointers into private memory). One
  cross-process lock guards it; `update(key, |slot| ...)` runs a whole
  read-check-write under that lock, so a "check the limit, then take it"
  step cannot race between workers. It uses linear probing with
  backward-shift deletion (no tombstones, so churning keys never fill it
  with dead slots); the capacity comes from a modparam and a full table
  returns `TableError::Full`. It is never freed. The closure's result is
  stored only after it returns, so a panic leaves the table unchanged.
  Its tests (`sdk/src/shm_table/tests.rs`) include a randomized model
  check against `HashMap` and forked processes sharing one table.
- Native OpenSIPS statistics (`rust_common::stat`), which are shared and
  atomic already.

The service modules all follow this: rust_concurrent_calls,
rust_credit_check, rust_refer_handler, rust_sst and rust_acl keep their
tables in `ShmTable`s, so any worker can handle any message of a call and
the MI process sees the same data.

Threads are possible (rust_http_webhook runs a one-thread runtime per
worker for delivery), but OpenSIPS logging and most of its API are not
thread-safe: only touch shared atomics from such threads and log from the
worker.

## Writing a new Rust module

The service modules share one layout; `rust_concurrent_calls` or
`rust_refer_handler` are good templates.

1. **Directory.** `modules-contrib/rust_<name>/` with `Cargo.toml`
   (`crate-type = ["cdylib", "staticlib"]`, depending on `opensips-rs`
   and, as needed, `rust-common`), `build.rs` using `opensips-build`, a
   `Makefile` copied from an existing service module (it includes the
   cargo-missing skip), and an empty C stub. Add the crate to the
   workspace members in `modules-contrib/Cargo.toml`, and to the module
   lists in `tests/build_skip.sh`, `tests/docs_examples.sh`,
   `tests/smoke.sh` and the packaging exclusion lists
   (`packaging/debian/rules`, `packaging/redhat_fedora/opensips.spec`).
2. **A pure state module** (`state.rs` or `shared.rs`) holding the logic
   and the shared-memory tables, with no FFI, unit-tested with
   `cargo test` (its tests in `state/tests.rs`). Tables live in
   `ShmTable`s created from modparams in `mod_init`.
3. **A thin `lib.rs`**: modparams, the `exports` table, and `extern "C"`
   wrappers that parse arguments, call into the state module inside
   `catch_unwind_ffi_mut()`, and set script variables, MI replies and
   statistics.
4. **`tests/e2e.sh`**, sourcing `../../rust/tests/lib.sh`: it starts a
   multi-worker OpenSIPS from this tree with `start_opensips "<cfg>"`,
   drives it with SIPp or sipsak, calls MI with `mi <cmd> [params]`, and
   reports with `check`/`pass`/`fail`/`finish`. Test what must hold
   across workers, since requests land on any of them.
5. **`README.md`** in the format of this one (`### Exported Parameters`,
   `### Exported Functions`, `### Exported MI Functions`,
   `### Exported Statistics`, one `#### name` heading per export), plus
   this test in `lib.rs`, which fails when the README and the exports
   drift apart:

   ```rust
   #[cfg(test)]
   #[test]
   fn readme_matches_exports() {
       let d = unsafe { rust_common::docs::readme_drift(&exports, env!("CARGO_MANIFEST_DIR")) };
       assert!(d.is_empty(), "README.md is out of step with the exports:\n{}", d.join("\n"));
   }
   ```

   Every ```` ```opensips ```` example in the README must pass
   `opensips -C` (checked by `tests/docs_examples.sh`); fragments that
   cannot stand alone go in ```` ```text ```` blocks.

## Testing

From `modules-contrib/`:

```bash
cargo test --workspace                     # unit tests, incl. README drift
cargo clippy --workspace
```

From the top of the source tree, after `make all` and the contrib build:

```bash
(cd modules-contrib && cargo build --release -p my-opensips-handler)
modules-contrib/rust/tests/smoke.sh                 # every module, one live request each
modules-contrib/rust/tests/smoke.sh rust rust_async # just rust.so, incl. async(rust_exec())
modules-contrib/rust_acl/tests/e2e.sh               # a module's end-to-end test
modules-contrib/rust/tests/docs_examples.sh rust    # README examples pass opensips -C
modules-contrib/rust/tests/build_skip.sh            # skip, not fail, without cargo
```

`smoke.sh` loads each module into an OpenSIPS built from this tree, runs
one of its functions on a live SIP request, and checks the reply and the
log (no crashes, no panics); the `rust_async` case runs
`async(rust_exec())` through TM against a local HTTP stub. The per-module
`tests/e2e.sh` scripts use `tests/lib.sh` and need SIPp; set
`KEEP_WORK=1` to keep their logs. `tests/sipp/` holds SIPp scenarios for
the `rust.so` functions and `tests/scripts/memory_leak_test.sh` a
long-running memory check.

## Service modules

| Module | What it does |
|---|---|
| [rust_acl](../rust_acl/README.md) | Blocklist/allowlist ACL from files (exact, prefix, regex, CIDR, glob) with live reload and temporary auto-blocks, shared by all workers |
| [rust_concurrent_calls](../rust_concurrent_calls/README.md) | Per-account concurrent call limits, counted in shared memory, released automatically with the dialog |
| [rust_credit_check](../rust_credit_check/README.md) | Prepaid credit check against an HTTP billing API, with a shared balance cache, debit on call end and billing failover |
| [rust_http_webhook](../rust_http_webhook/README.md) | Fire-and-forget HTTP webhooks with retries, batching and a bounded queue |
| [rust_refer_handler](../rust_refer_handler/README.md) | REFER/NOTIFY call-transfer tracking (RFC 3515) with transfer-target policy |
| [rust_sst](../rust_sst/README.md) | SIP Session Timers (RFC 4028) on dialogs, with per-account policies |
