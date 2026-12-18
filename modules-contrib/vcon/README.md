# vcon module

Builds a vCon (a JSON conversation record, IETF
[draft-ietf-vcon-vcon-core-05](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05))
for each call the script selects, with the call's recorded audio referenced
by HTTPS URL and content hash, or carried inline.

> **Status: implemented and tested** (§14): signaling-only and failed calls,
> rtpengine-recording completion by notice or MI, inline and URL media,
> per-stream output, the pending journal, and a real rtpengine run. This
> README is the specification the module is built against, test first.
> Section numbers written as `core-05 §x.y` refer to the draft; every other
> section number refers to this page.
>
> **Target: `core-05` only.** `core-04` is deprecated for this module.
> `core-05` is not compatible with `core-04` (syntax version `"0.5.0"`, a
> required Session Object, Events in place of `party_history`, no
> `recording-set` or `transfer` dialog types). The module writes and
> validates `core-05` containers only.

## 1. The problem this module solves

OpenSIPS carries the signaling of a call but never its media. RTP flows
through rtpengine or rtpproxy, or for SIPREC to a Session Recording Server.
A vCon needs both, so the module has three jobs, and writing JSON is the
easy one:

1. **Select.** The script decides which calls get a vCon (`vcon_start()`).
2. **Instruct the media layer.** The module produces the instructions that
   make the media component record *this* call. The file gets a name the
   module chose and carries a correlation key the module can match later.
3. **Learn when and where the media is finished, then assemble.** No media
   component tells a proxy "the file for call X is complete, here is its
   hash" (§3). The module closes that gap itself:
   - it receives a completion notice keyed by its own correlation key;
   - it checks that the file really is complete;
   - it hashes the file;
   - only then does it write the vCon.

What the module never does: touch RTP, transcode audio, host files, sign
(JWS) or encrypt (JWE) containers, or claim consent was obtained.

## 2. Overview of one call

```
 INVITE ─► script: vcon_start()                      ctx in shm, vCon UUID allocated
           rtpengine_offer("... $vcon(rtpengine)")   record-call=yes metadata=vcon:<uuid> recording-pattern=<uuid>-%t
 200 OK ─► dialog confirmed                          answer time captured
 BYE    ─► dialog terminated                         end time captured; ctx → WAITING_MEDIA; pending journal written
           rtpengine_delete (+ delete-delay)         rtpengine-recording closes the file(s)
           notify-uri ─► <httpd>/vcon/notify?token=…  key + file name matched to ctx → file recorded on ctx
 vcon writer process: open file (no symlinks), verify complete, SHA-512, stream JSON to
                      <spool>/.tmp, fsync, rename to <spool>/<uuid>.vcon, raise E_VCON_READY
```

When a vCon is written:

- **A call that is never answered** needs no media. Its vCon is written as
  soon as the dialog fails.
- **A call whose media never arrives** is written when `media_wait` expires,
  and the vCon says so (§6).

## 3. What the media layer can and cannot tell the proxy

These facts were checked against the sources: OpenSIPS master `030b9bada9`,
Kamailio master `a119aba606`, rtpengine master `ba0f0332f`, rtpproxy master
`fb555453`. They decide the design.

| Component | Records when | Tells the proxy it finished? | Hash/size reported? |
|---|---|---|---|
| rtpengine + rtpengine-recording | `record-call=yes` on offer/answer, or `start recording` | **Yes, out of band**: `notify-uri` sends one HTTP request **per file**, with details in `X-Recording-*` headers | No |
| rtpproxy | `R`/`C` command | No. With `-S`, a spool→record-dir rename is the only signal | No |
| SIPREC SRS (OpenSIPS `siprec`, Kamailio `siprec`) | start function | No. The proxy learns only the SRS reply (OpenSIPS) or failures (Kamailio) | No |

Each consequence below is a rule of this design.

- **The module computes the content hash itself**, from the bytes it reads.
  The form is `sha512-` plus the unpadded base64url SHA-512 digest
  (`core-05 §2.2`).
- **The module chooses the file name.** rtpengine-recording is told
  `recording-pattern=<uuid>-%t` per call. `%t` is `mix` for mixed output
  and the SSRC in 8 lowercase hex digits for per-stream output. The notice's
  `X-Recording-File-Name` is that name plus `.wav` or `.mp3`, with no
  directory.
- **The module never trusts a reported path.** rtpengine-recording adds a
  collision suffix (`-1`…`-19`) when the target already exists, and its
  notices still report the unsuffixed name. With a UUID in the name, that
  only happens when recording is stopped and restarted within one call, or
  when the daemon replays a spool file after its own restart. When the
  writer sees a suffixed sibling (`<uuid>-<type>-N.<fmt>`), it does not
  guess: the media is "missing: recording restarted mid-call" (§6).
  Stopping and restarting recording during a vCon call is unsupported.
- **The correlation key travels in rtpengine's `metadata`.** It is echoed
  verbatim as `X-Recording-Call-Metadata`.
- **A notice is not proof the file is complete.** rtpengine-recording queues
  the notice before it `fclose`s the file (`output.c` `output_close`), so
  the last stdio buffer may still be unwritten when the notice arrives. The
  writer therefore checks completeness itself:
  - for WAV, the RIFF size must equal the file size − 8, and the `data`
    chunk must fit;
  - for MP3, the size must be unchanged across two checks one second apart;
  - it retries up to `complete_retries` times (default 5, one second apart)
    before declaring the media missing.
- **Completion is per file, not per call.** Mixed output gives one notice;
  per-stream output gives one per SSRC (§5.3).
- **The mix file closes only when rtpengine destroys the call**: after
  `delete` plus rtpengine's `delete-delay` (default 30 s), or after
  rtpengine's own timeouts if the script never deletes. `media_wait` must
  exceed that, and its default of 120 s does.

Unsupported rtpengine-recording settings: `notify-purge` and
`notify-record`, and any `output-storage` without `file`. The first two
delete the file before the module can read it, or send it as a multipart
body. Under any of them the media is reported as "missing: file absent", not
silently dropped.

## 4. Script interface

### 4.1 Function

`vcon_start([flags])` selects the current call.

- Use it on the initial INVITE only (REQUEST_ROUTE).
- It creates the dialog if needed, allocates the vCon UUID, and captures
  the caller, the callee and the Session-ID header from the request.
- It returns 1, or a negative code:
  - -1: internal error;
  - -2: already started for this dialog;
  - -3: the `max_calls` table is full.

`flags` is optional and comma separated:

| Flag | Effect |
|---|---|
| `no-media` | Signaling-only vCon; no recording is expected or waited for |
| `media=mixed` / `media=single` | Overrides the `rtpengine_output` modparam for this call (§5.3) |
| `inline` | Carry the audio inline (base64url) instead of by URL, subject to `inline_max_bytes` |
| `pai` | Take the caller identity from P-Asserted-Identity when present |

### 4.2 Pseudo-variables

- `$vcon(uuid)` is the call's vCon UUID, available after `vcon_start`.
- `$vcon(rtpengine)` is the set of rtpengine flags that make rtpengine
  record this call under the module's name and key:
  `record-call=yes metadata=vcon:<uuid> recording-pattern=<uuid>-%t`.
  Append it to the flags of `rtpengine_offer`, `rtpengine_answer` or
  `rtpengine_manage`. When the call is anchored through `rtp_relay`, append
  it to `$rtp_relay_ctx(flags)` instead. The OpenSIPS flag parser passes
  `key=value` pairs through unchanged, including `%`, `:` and `|`.
- `$vcon(state)` is one of `active`, `waiting_media`, `ready`, `writing`,
  `done`. `done` means the writer has finished with the call and released
  it; `$vcon(uuid)` still answers, because the dialog keeps its own copy of
  the UUID.

### 4.3 Example

```opensips
loadmodule "dialog.so"
loadmodule "httpd.so"
loadmodule "rtpengine.so"
loadmodule "vcon.so"
modparam("httpd", "ip", "127.0.0.1")
modparam("httpd", "port", 8888)
modparam("vcon", "spool_dir", "/var/spool/opensips/vcon")
modparam("vcon", "media_dir", "/var/lib/rtpengine-recording")
modparam("vcon", "media_url_base", "https://media.example.com/rec/")
modparam("vcon", "notify_token", "change-me-to-a-long-random-string")
modparam("vcon", "uuid_domain", "proxy-1.example.com")

route {
	if (is_method("INVITE") && !has_totag() && $rU =~ "^1800") {
		vcon_start();
		rtpengine_offer("replace-origin $vcon(rtpengine)");
	}
	...
}
```

And in `rtpengine-recording.conf`:

```
notify-uri = http://127.0.0.1:8888/vcon/notify?token=change-me-to-a-long-random-string
output-storage = file
output-mixed = true
mix-method = direct
```

## 5. Media backends

### 5.1 rtpengine (supported)

Recording is opt-in per call: `record-call=yes` on the offer. The module
never sends ng commands itself. The script passes `$vcon(rtpengine)` to the
rtpengine call it already makes, so set selection, node pinning and failover
stay where they are.

rtpengine keeps only the last non-empty `metadata` it was sent for a call. A
script that already sends `metadata` must combine the two as `k:v|k:v`
(`metadata=vcon:<uuid>|other:value`). The module reads only its own `vcon:`
key.

### 5.2 The completion receiver

The module registers `/vcon/notify` on the `httpd` module. rtpengine-recording
sends one GET, or POST with `notify-post`, per finished file. It retries any
non-2xx reply, by default 10 times over about 85 minutes, so the reply codes
are chosen for that.

| Request | Reply | Counted in |
|---|---|---|
| `token` query argument missing or wrong (compared in constant time) | 403 | `notify_rejected` |
| valid, for a call this module is waiting on | 200 | `notify_accepted` |
| permanently unusable: unknown UUID, malformed name, call already written, call that failed (early media of an unanswered call) | 200, so rtpengine does not retry what can never succeed | `notify_ignored` |

A notice is valid when all of these hold:

1. `X-Recording-Call-Metadata` holds `vcon:<uuid>`, the UUID is well formed,
   and a context with that UUID exists.
2. The basename in `X-Recording-File-Name` is exactly `<uuid>-<type>.<fmt>`
   for this call, where:
   - `<type>` is `mix` or 8 lowercase hex digits;
   - `<fmt>` is `wav` or `mp3`.

   Anything else is ignored: a directory, `..`, a suffix, a NUL, CR or LF,
   or a different UUID. The file read is `media_dir` + that basename, never
   the reported full path.
3. A call still `ACTIVE` (BYE not yet seen) gets the file **recorded but not
   completed**. Nothing is written before the dialog ends. A call the writer
   is re-checking takes the file too: the writer sees it at its next check,
   because rtpengine-recording does not retry a notice answered 200.
4. A call keeps at most 8 files. A ninth is answered 200 and not kept, and
   the call is marked: its vCon says the media is "missing: more media files
   than a vCon keeps" rather than present part of the recording as all of it.

The writer records the stream start from `X-Recording-Stream-Start-Time`
(§7) and, for per-stream output, the party from `X-Recording-Tag` (§5.3).

Request headers are read with libmicrohttpd directly (the `httpd` callback
receives the MHD connection, and its API exposes only query arguments), so
the module links `-lmicrohttpd`.

The token is required. Without it, anyone who can reach `httpd` could time a
notice for a guessed UUID (§7.1 UUIDs are time-ordered). Bind `httpd` to
loopback or a management address as well.

### 5.3 Mixed and per-stream output

`rtpengine_output` must match the recording daemon.

- **`mixed`** (recommended) gives one file per call and one `recording`
  dialog, complete when the `mix` file arrives.
  - With `mix-method = direct` the file is a one-channel mix, and `parties`
    is `[0, 1]`: both parties contributed to the one channel
    (`core-05 §4.5.4`).
  - With `mix-method = channels` the file has N channels, and §4.5.4
    requires a `parties` array of N entries. rtpengine assigns channels in
    the order it saw the streams, which the module cannot observe. So the
    writer reads N from the WAV header and writes `[[0,1], [0,1], …]`
    (N entries, each "potentially contributed by 0 and 1"). It never claims
    a channel-to-party mapping it did not observe.
- **`single`** gives one file per SSRC, each its own one-channel `recording`
  dialog.
  - A file is attributed to a party **only** when its notice's tag equals
    the call's From-tag or To-tag; otherwise its `parties` is omitted.
  - rtpengine does not say how many streams there will be, so the call is
    complete `single_settle` seconds (default 5) after the last notice that
    followed the dialog's end.

### 5.4 Other recorders: report through MI

rtpproxy and SIPREC servers tell the proxy nothing when a recording ends. The
module offers a generic completion path instead of guessing: MI
`vcon_media(uuid, file[, start_time][, tag])`.

- The file name obeys the §5.2 basename rule.
- The call obeys the same `ACTIVE`/ended rule.
- A hook on the recorder's host, or the SRS itself, makes the call.

Only WAV and MP3 are accepted. rtpproxy writes RTP or pcap captures, not
audio, so rtpproxy recording is not supported until something converts it
(rtpproxy's `extractaudio`) and reports the WAV. For SIPREC, put
`$vcon(uuid)` into the session metadata
(`$siprec(session_custom_extension)`) so the SRS can name its file after it.

Without a report, both end as "media missing" after `media_wait` (§6).

## 6. What the vCon says when media is missing

`core-05` has no field meaning "this container is an incomplete record of
the conversation". Both obvious substitutes are wrong:

- **`incomplete`** means the *call* failed to be set up (`core-05 §4.5.1.3`),
  not that the recorder missed it. Writing it for a missing file would
  report a failure that did not happen.
- **Leaving out the `recording` dialog** makes an answered call read as a
  conversation with no media.

So for an answered call whose media did not arrive (timeout, file absent,
incomplete, unreadable, a suffixed sibling, over `inline_max_bytes`, more
files than a vCon keeps), the
module does three things:

- It writes the `recording` dialog with `start`, `duration` and `parties`
  and **no content**. `core-05` Table 5 makes content SHOULD, not MUST, and
  waives `mediatype` when content is absent.
- It adds one attachment, `purpose: "media_status"`. It carries `start`,
  `party` (the recorder party, §7), `session: 0`,
  `mediatype: "application/json"`, `encoding: "json"` and the body
  `{"status": "missing", "reason": "..."}`. This is an ordinary attachment:
  `purpose` has no restricted values (`core-05 §4.6.1`), so it is not an
  extension and is not listed in `extensions`.
- It raises `E_VCON_READY` with `media_status=missing` and the same reason,
  and logs it.

All three are built from **one** reason string, and a test fails if they
differ. Content is never silently truncated: over the inline cap is reported
as "missing: over inline_max_bytes", not as a shorter recording.

## 7. The vCon written (core-05)

| core-05 element | Source |
|---|---|
| `vcon` | `"0.5.0"` always (`§4.1.1` requires the value) |
| `uuid` | version 8 UUID per `core-05 §4.1.2` (§7.1) |
| `created_at` | time the vCon is written |
| `parties[0]` | Caller. See the party rules below the table |
| `parties[1]` | Callee. See the party rules below the table |
| `parties[2]` | The recorder: `type: "organization"`, `name` = `server_id`. It is the `party` of every attachment (`core-05 §4.6.3`: the entity adding an attachment SHOULD be a party). It is not a session receiver |
| `sessions[0]` | `start` = INVITE time; `duration` = end − start; `parties: [0, 1]` (caller first = implied originator, `§4.2.3–4.2.4`); `dialog` = every dialog index; `session_id` = `{"local": …, "remote": …}` from a valid RFC 7989 Session-ID header (32 lowercase hex digits each; a malformed header is left out) |
| `dialog[]` answered | `type: "recording"` with the fields below the table |
| `dialog[]` not answered | `type: "incomplete"`, `start` = INVITE time, `duration` = setup to failure, `parties: 0` (caller only, `§4.5.4`), `disposition` from §7.2, plus the `sip_*` fields |
| `attachments[]` | the `media_status` attachment of §6, when needed |
| `extensions` | `["sip-signaling"]` (`draft-howe-vcon-sip-signaling`, Compatible, never `critical`). `core-05 §4.1.3` makes listing every extension used a MUST |

Rules for the two call parties:

- **Caller:** `sip` is the From addr-spec, or P-Asserted-Identity with the
  `pai` flag.
- **Callee:** `sip` is the To addr-spec.
- **Both:**
  - `tel` is written when the user part is E.164 (`+` and digits).
  - `name` is the display name when present.
  - `validation: "none"` is written because the proxy did not verify the
    identity.
  - A value that is not valid UTF-8, or holds a NUL, is **left out** (and
    counted in `fields_dropped`) rather than failing the vCon.

Fields of an answered `recording` dialog:

- `start` comes from `X-Recording-Stream-Start-Time`, or the answer time for
  an MI report without one. `core-05 §4.5.2` defines it as the beginning of
  the recording.
- `duration` is taken from the WAV header and left out for MP3.
- `parties` follows §5.3.
- `mediatype` is `audio/x-wav` or `audio/x-mp3`, both on the
  `core-05 §4.5.5` list.
- `filename` is the file's name.
- The content is either `url` (`media_url_base` + file name) plus
  `content_hash`, or `encoding: "base64url"` plus `body` plus
  `content_hash`.
- The `sip_call_id`, `sip_from_tag` and `sip_to_tag` fields
  (`sip-signaling` §5) are added.

Not emitted:

- `critical`;
- `events` (no transfer or hold tracking in the first version);
- `analysis`, `redacted_from`, `amended_from`;
- consent or lawful-basis attachments;
- signatures.

### 7.1 The UUID

`core-05 §4.1.2` defines the UUID as a version 7 layout in which `rand_b`
is the high 62 bits of SHA-1 of the host's FQHN, with version 8 and the
RFC 9562 variant. That fixes `rand_b` per host, so within one millisecond
only the 12-bit `rand_a` varies. With every process drawing `rand_a` at
random, two calls in the same millisecond collide with probability 1/4096.

The module uses RFC 9562 §6.2 **Method 1** (a fixed-length dedicated
counter):

- `rand_a` is a counter kept in shared memory with the last timestamp used.
- It is seeded at random at each new millisecond.
- When the counter wraps within a millisecond, the timestamp advances by one.
- The timestamp never goes backwards, even if the clock is stepped.

UUIDs from one instance therefore never collide. Two instances with the
same FQHN still can, including OpenSIPS and Kamailio on one host, an HA
pair, or containers. So `uuid_domain` must be unique per instance. The
draft allows "a subdomain" for this, so use `proxy-1.example.com` rather
than the shared service name.

### 7.2 Disposition (`core-05 §4.5.8`)

| Final outcome | disposition |
|---|---|
| 486, 600 | `busy` |
| 408, 480, 487 after the caller's CANCEL, local `fr_inv_timeout` | `no-answer` |
| 503 | `congestion` |
| any other failure | `failed` (the SHOULD for an unknown reason) |

`hung-up` is not used: `core-05` defines it as hanging up "before any
conversation" on a call that was made. A proxy cannot tell that apart from
`no-answer`.

## 8. Output and delivery

The writer process streams the JSON, including any inline base64url body,
straight to `<spool_dir>/.tmp/<uuid>`. It then `fsync`s it and `rename`s it
to `<spool_dir>/<uuid>.vcon`, so a reader never sees a partial file. Last, it
raises `E_VCON_READY` with `uuid`, `path`, `call_id` and `media_status`. A
large recording is never held whole in memory.

Forwarding is left to existing transports (`event_route`, `event_nats`,
`event_rabbitmq`, `event_kafka`), so the module has no HTTP client and no
retry queue of its own.

## 9. Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `spool_dir` | required | Where finished vCons are written; under 512 bytes |
| `media_dir` | required unless every call is `no-media` | Where the recorder writes files (the module only reads) |
| `media_url_base` | empty | `https://` prefix for recording URLs; must start with `https://` (`core-05 §2.4.1`) and be under 384 bytes. Empty means inline only |
| `inline_max_bytes` | 5000000 | Largest file carried inline; above it the media is "missing" (§6) |
| `media_wait` | 120 | Seconds after the call ends to wait for media; must exceed rtpengine's `delete-delay` |
| `single_settle` | 5 | Seconds of quiet that complete a `single` call (§5.3) |
| `complete_retries` | 5 | Completeness re-checks, one second apart (§3) |
| `rtpengine_output` | `mixed` | `mixed` or `single` (§5.3) |
| `max_calls` | 10000 | Calls tracked at once (shared memory) |
| `uuid_domain` | host name | FQHN for the UUID's `rand_b`; unique per instance (§7.1) |
| `server_id` | `uuid_domain` | Name of the recorder party |
| `notify_root` | `vcon` | `httpd` root of the completion receiver |
| `notify_token` | required for the receiver | Shared secret in the `token` query argument |

## 10. MI, statistics, events

- **MI:** `vcon_list` (UUID, Call-ID, state, files so far) and `vcon_media`
  (§5.4).
- **Statistics:** `started`, `written`, `media_ok`, `media_missing`,
  `notify_accepted`, `notify_ignored`, `notify_rejected`,
  `fields_dropped`, `table_full`, `active` (gauge), `waiting` (gauge).
- **Event:** `E_VCON_READY` (§8).

## 11. Processes, state and restart

- **Shared state.** The call context lives in shared memory, keyed by the
  vCon UUID. The dialog holds only a copy of the UUID, never a pointer to
  the context: the writer frees the context once its vCon is written,
  which can be before the dialog is gone, so every dialog callback,
  `$vcon(...)` read, notice and MI command looks the call up by UUID under
  the one lock.
- **One process does the file I/O.** A dedicated vcon writer process does
  all of it: completeness checks, hashing, base64, writing, journaling.
  Other processes only change the call's state under the lock. Every 100 ms
  the writer takes the calls that are ready, or whose wait has run out, and
  writes each one outside the lock. There is no queue to fill and no IPC
  message to lose, so a notice is never refused for load.
- **Where the dialog end callbacks run.** That is the BYE's worker, the
  MI process, or the dialog timer process. The module only changes state
  there.
- **Dialog events in any order.** Each event acts only in the state it
  applies to (`shared/vcon_state.c`), so no order moves a call backwards:
  - a failure counts only before an answer, and an end only while active;
  - a 2xx that follows a reported failure (the dialog module allows it)
    revives the call as answered, unless its vCon is already being written;
  - no event touches a call the writer has taken;
  - `DLGCB_DESTROY` is the last word: a call still active when its dialog
    goes away (a stateless reply, a dropped INVITE, an early dialog cleaned
    up) ends there, so it is written and never holds a slot forever.
- **A failed write loses nothing.** When the vCon cannot be written (a full
  or failing spool), the call stays in the table and in its journal, and
  the writer tries again after 1, 2, 4… seconds, up to a minute apart. A
  journal that cannot be written is retried every 5 seconds.
- **Pending journal.** The writer journals every call waiting for media to
  `<spool_dir>/.pending/<uuid>.journal` (atomic write), and again whenever
  a notice adds a file (and every call whose vCon could not be written).
  It removes the journal once the vCon is on disk and before raising
  `E_VCON_READY`, and at startup drops a journal whose vCon already exists,
  so a call is never written or announced twice. Strings
  are stored base64url, so any header bytes survive. At startup the module
  reloads every valid journal with a fresh `media_wait`, so a restart
  between the BYE and the media notice loses nothing: rtpengine-recording
  retries the notice and finds the call again. A journal that is not a
  regular file, not named `<uuid>.journal`, or not well formed is logged
  and left in place for the operator. While OpenSIPS stops, the writer stops
  at once and acts on no deadline, so a call cut short stays journaled.
  Calls still in progress when OpenSIPS stops are lost; their files remain
  under `media_dir`, named by UUID. The call table is not freed at
  shutdown: the dialog module fires `DLGCB_DESTROY` from its own destroy,
  which can run after this module's.
- **Dialog clustering.** With sharing tags, `DLGCB_EXPIRED` runs only on the
  active node, while this module's state is local. Run vcon calls on one
  node, or accept that a failover loses those calls' vCons.
- **Calls longer than the dialog timeout** end by `DLGCB_EXPIRED` while
  rtpengine is still recording. Set the dialog timeout above your longest
  call.

## 12. Limitations (first version)

- Two parties only. No transfers, conferences or forks, and no `events`.
- No signing, encryption, consent or lawful basis.
- Stopping and restarting recording within one call is unsupported (§3).
- `mix-method = channels` is written without a channel-to-party mapping
  (§5.3).
- rtpproxy and SIPREC need an external report (§5.4).
- The module does not host media: `media_url_base` is the operator's
  promise.

## 13. One core, two proxies (OpenSIPS and Kamailio)

A Kamailio module with the same behavior is built alongside this one, on the
NormB/kamailio fork (`src/modules/vcon`). Two directories are identical in
both trees. The vCon itself is produced by a **proxy-independent core**
(`core/`) that both modules compile unchanged:

| Core file | Does |
|---|---|
| `vcon_b64.c` | base64url without padding (`core-05 §2.3`), and a strict decoder for the journal |
| `vcon_json.c` | JSON writer with caller-supplied allocator. It escapes quotes, backslash and control characters; refuses embedded NUL and invalid, overlong, surrogate or out-of-range UTF-8; writes RFC 3339 times with milliseconds and exact decimal durations |
| `vcon_uuid.c` | the version 8 layout of §7.1 and a strict UUID validator |
| `vcon_hash.c` | streaming SHA-512 of an open fd → `sha512-<base64url>` (libcrypto) |
| `vcon_media.c` | open without following symlinks, require a regular file, WAV completeness, channel count and duration |
| `vcon_name.c` | the §5.2 basename rule and the `vcon:<uuid>` metadata parser |
| `vcon_build.c` | call record (a plain C struct) → `core-05` container, all §6/§7 rules |

The core uses no proxy headers, no proxy allocator and no proxy JSON library
(OpenSIPS has cJSON, Kamailio srjson). The same files and the same unit
tests serve both modules.

The call table, the writer, the journal and the media-report rules form a
**shared layer** (`shared/`), also identical in both trees. It reaches the
proxy only through `vcon_sys.h` (the proxy's headers for `str`, logging,
memory and locks) and `shared/vcon_glue.h`: the configuration, a statistics
hook, the ready-event hook, a shutdown test and a per-pass writer hook, each
implemented by the proxy's module file.

`core/MANIFEST` and `shared/MANIFEST` pin every file by SHA-256. The
OpenSIPS core tests check both, and the Kamailio build checks both, so a
change made in one tree and not the other shows up.

The proxy glue differs where the proxies differ:

| Concern | OpenSIPS | Kamailio |
|---|---|---|
| Answer time | `DLGCB_CONFIRMED` | `DLGCB_CONFIRMED_NA` (the 2xx; `DLGCB_CONFIRMED` is the ACK) |
| Call end | `DLGCB_TERMINATED`, `DLGCB_EXPIRED`, `DLGCB_FAILED`, `DLGCB_DESTROY` | same |
| Dialog | `vcon_start` creates it when needed; the UUID rides in a dialog context slot | the script calls `dlg_manage()` first; the UUID rides in the dialog variable `vcon_uuid` |
| Completion receiver | `httpd` callback at `/vcon/notify` | `event_route[xhttp:request]` calls `vcon_notify()`, which reads the token and `X-Recording-*` headers from the request |
| Generic completion | MI `vcon_media` | RPC `vcon.media` |
| Listing | MI `vcon_list` | RPC `vcon.list` |
| Ready notification | `E_VCON_READY` event (any EVI transport) | `event_route[vcon:ready]` (or a KEMI `event_callback`) with `$vcon(uuid)`, `$vcon(path)`, `$vcon(call_id)`, `$vcon(media_status)`; the script calls `nats_publish`, `evapi_relay`, `http_async_send`… |
| Statistics | `vcon:` statistics | `vcon` counters (`cnt.get vcon <name>`) |
| Shutdown test | `sr_get_core_status() == STATE_TERMINATING` | `ksr_shutdown_phase()` |
| Writer upkeep, each pass | runs pending IPC jobs | `cfg_update()`; the ready event route resets the message environment after it runs |
| Script API | `cmd_export_t` | `cmd_export_t` **and** KEMI (`vcon_start`, `vcon_start_flags`, `vcon_notify`) |
| rtpengine flags | `$vcon(rtpengine)` in `rtpengine_offer` or `rtp_relay` flags | `$vcon(rtpengine)` in `rtpengine_offer`/`rtpengine_manage` flags; both modules pass `key=value` pairs into the ng dictionary unchanged |
| SIPREC correlation | `$siprec(session_custom_extension)` | `$siprec(extensiondata)`; the SRS Call-ID is `siprec-<uuid>-<Call-ID>` |
| Session-ID (RFC 7989) | read from the INVITE | read from the INVITE (Kamailio has no parser for it) |
| Docs | this README | docbook `doc/vcon.xml` + `vcon_admin.xml`, README generated from them (Kamailio's convention) |
| Build | `Makefile` in `modules-contrib/vcon`, links `-lcrypto -lmicrohttpd` | `CMakeLists.txt`; needs libcrypto, so it goes in a dependency group in `cmake/groups.cmake`, not `MOD_LIST_BASIC` |

## 14. Testing

- **Core unit tests** (`core/test`, built with ASan and UBSan) cover
  adversarial inputs: backslashes, quotes, CR/LF, control characters,
  embedded NUL, invalid UTF-8, empty and boundary values, path traversal,
  and symlinks.
- **Shared-layer unit tests** (`shared/test`, ASan and UBSan, against
  stand-ins for the proxy) drive the call table, media reports, journal and
  writer one step at a time: dialog events in every order, reports during a
  re-check and past 8 files, a spool that cannot take the vCon, a failed
  journal write, a recording restarted mid-call, a restart after the vCon
  was written, and the configuration limits. Each was checked to fail
  against the code it guards.
- **Schema validation.** Every container the core builds is checked against
  the `core-05` Appendix C JSON schema. The checks also apply the Appendix D
  CDDL's regular expressions (HTTPS URL, `content_hash`, UUID), and
  negative cases must fail.
- **End-to-end tests** (`test/e2e.sh`) drive calls through OpenSIPS with
  SIPp. They cover:
  - configuration refusals, answered, failed and `no-media` calls, a dialog
    without `vcon_start`, `vcon_start` twice, and `$vcon` read after the
    vCon is written;
  - media reported with a simulated rtpengine-recording notice: valid, bad
    or missing token, unknown UUID, a path or another call's UUID in the
    name, a suffixed sibling, two different keys, a notice before the BYE,
    a repeated notice, and a late one;
  - inline media, a truncated WAV, a symlink, no notice at all, per-stream
    output, MI `vcon_media`, and an MP3 still growing after its notice;
  - a restart between the BYE and the notice, with corrupt, symlinked and
    misnamed journals beside the real one;
  - a call answered statelessly, a spool that cannot take the vCon until it
    recovers, and a stop with a call in progress.

  Each written file is validated against the schema.
- **Real recording** (`test/rtpengine.sh`) runs a private rtpengine and
  rtpengine-recording (kernel table 1, no firewall rule, no config file),
  sends G.711 from a pcap, and checks that the vCon references exactly the
  file the recorder wrote, hash and all.
