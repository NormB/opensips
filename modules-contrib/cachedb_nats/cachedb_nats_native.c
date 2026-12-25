/*
 * Copyright (C) 2025 OpenSIPS Solutions
 * Copyright (C) 2025 Norm Brandinger <n.brandinger@gmail.com>
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 */

/*
 * cachedb_nats_native.c — Advanced NATS operations beyond basic cachedb
 *
 * This file provides extended NATS functionality that goes beyond the standard
 * cachedb get/set/remove interface:
 *
 *   - KV history:  Retrieves the full version history of a NATS KV key
 *     and returns it as a JSON array (w_nats_kv_history).
 *
 *   - Raw commands:  A cachedb raw_query dispatcher that supports KV KEYS,
 *     KV PURGE, and KV BUCKET INFO commands (nats_cache_raw_query_impl).
 *
 *   - Map operations:  Composite key (prefix:subkey) operations that emulate
 *     hash-map semantics on top of flat NATS KV (nats_cache_map_get/set/remove).
 *
 * All functions in this file run on OpenSIPS worker process threads (post-fork).
 * They use pkg_malloc for per-process allocations and access shared NATS
 * connections via the nats_pool API.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <stdint.h>

#include "../../dprint.h"
#include "../../timer.h"
#include "../../mem/mem.h"
#include "../../pvar.h"
#include "../../cachedb/cachedb.h"

#include "cachedb_nats_native.h"
#include "cachedb_nats.h"
#include "cachedb_nats_dbase.h"
#include "../nats/nats_bind.h"
#include "../nats/nats_pool.h"
#include "../nats/nats_redact.h"   /* nats_redact_key */
#include "../nats/nats_rl.h"   /* rate-limited outage WARN */
#include "cachedb_nats_expiry.h"
#include "../nats/nats_str.h"
#include "../nats/nats_err.h"   /* NATS_ERR_TEXT */
#include "../../mi/mi.h"
#include "../../mi/item.h"

#ifdef UNIT_TESTS
/* the unit tests make a pvar write fail / capture what is written */
int (*cn_ut_pv_set_value)(struct sip_msg *msg, pv_spec_p sp, int op,
	pv_value_t *value) = pv_set_value;
#define pv_set_value(m, s, o, v) cn_ut_pv_set_value((m), (s), (o), (v))
#endif

/* maximum buffer sizes (reuse from dbase.h) */
#define NATS_NATIVE_KEY_BUF   512
#define NATS_NATIVE_VAL_BUF   4096
#define NATS_MAP_KEY_BUF      1024
#define NATS_HISTORY_BUF      8192
#define NATS_RAW_CMD_BUF      256

/* Structural separator between the (hex-escaped) map key and field in a
 * composed map subject:  enc(key) '.' enc(field).  '.' is the NATS subject
 * token separator, so an exact server-side prefix filter "enc(key).>" can
 * list one map without scanning the whole bucket.  Both components are
 * hex-escaped (nats_map_encode) so they never contain a raw '.', keeping the
 * structure unambiguous and letting users put any byte in a key/field. */
#define NATS_MAP_SEP    '.'

/* nats_str_to_buf() was consolidated into modules-contrib/nats/nats_str.h as
 * nats_str_to_buf(). */

/* libnats waits for ever in a listing without options; ms is the limit for the
 * whole of it, 0: none. */
static kvWatchOptions *list_opts(kvWatchOptions *o, int64_t ms)
{
	nats_dl.kvWatchOptions_Init(o);
	o->Timeout = ms;
	return o;
}

/* The synchronous request/reply script function was removed:
 * the nats_consumer module's request/reply export is the single owner
 * (headers + async support). */

/* ================================================================== */
/*               Script function: nats_kv_history                     */
/* ================================================================== */

/**
 * Retrieve the version history of a KV key as a JSON array.
 *
 * Script usage:
 *   nats_kv_history("usrloc.alice", $var(history));
 *   # $var(history) = [{"rev":1,"value":"..."},{"rev":2,"value":"..."}]
 *
 * Returns:
 *   1  success (JSON array stored in result_var)
 *  -1  error
 *  -2  key not found
 */
int w_nats_kv_history(struct sip_msg *msg, str *key, pv_spec_t *result_var)
{
	kvStore *kv;
	kvEntryList list;
	kvWatchOptions wo;
	natsStatus s;
	char key_buf[NATS_NATIVE_KEY_BUF];
	char *buf;
	int buf_size = NATS_HISTORY_BUF;
	int pos, i, entry_count, hist_trunc;
	pv_value_t val;

	if (!key || !result_var) {
		LM_ERR("null parameter\n");
		return -1;
	}
	if (validate_kv_key(key) < 0)
		return -1;

	/* Fast-fail when the broker is down (see the other w_nats_kv_* ops). */
	if (!nats_pool_is_connected()) {
		nats_cdb_disconnected_warn("kv_history");
		LM_DBG("NATS disconnected — kv_history deferred (fast-fail)\n");
		return -1;
	}

	/* get KV store from the shared pool */
	kv = nats_pool_get_kv(kv_bucket, kv_replicas, kv_history,
		(int64_t)kv_ttl);
	if (!kv) {
		LM_ERR("failed to get KV store for bucket '%s'\n", kv_bucket);
		return -1;
	}

	if (nats_str_to_buf(key, key_buf, sizeof(key_buf)) < 0)
		return -1;

	memset(&list, 0, sizeof(list));
	s = nats_dl.kvStore_History(&list, kv, key_buf,
		list_opts(&wo, nats_pool_kv_op_timeout_ms));

	if (s == NATS_NOT_FOUND) {
		LM_DBG("key '%s' not found in history\n", key_buf);
		return -2;
	}
	if (s != NATS_OK) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key_buf, _rk, sizeof(_rk));
		LM_ERR("kvStore_History failed for '%s': %s\n",
			_rk, NATS_ERR_TEXT(s));
		return -1;
	}

	entry_count = list.Count;

	/* build JSON array of historical values */
	buf = pkg_malloc(buf_size);
	if (!buf) {
		LM_ERR("no more pkg memory for history buffer\n");
		nats_dl.kvEntryList_Destroy(&list);
		return -1;
	}

	pos = 0;
	hist_trunc = 0;

	/* snprintf() returns the number of bytes it WOULD have written, which
	 * on truncation exceeds the size limit and can push `pos` past
	 * buf_size.  The next call would then compute buf_size - pos as a
	 * negative int that converts to a huge size_t, defeating the bound
	 * and overrunning the buffer.  Clamp pos after every advance so the
	 * remaining size can never underflow. */
#define HIST_ADVANCE(...) do { \
		int _w = snprintf(buf + pos, (size_t)(buf_size - pos), \
			__VA_ARGS__); \
		if (_w < 0) { pos = buf_size - 1; hist_trunc = 1; } \
		else { \
			pos += _w; \
			if (pos >= buf_size) { pos = buf_size - 1; hist_trunc = 1; } \
		} \
	} while (0)

	HIST_ADVANCE("[");

	for (i = 0; i < list.Count && pos < buf_size - 128; i++) {
		kvEntry *e = list.Entries[i];
		const char *eval = nats_dl.kvEntry_ValueString(e);
		int eval_len = nats_dl.kvEntry_ValueLen(e);

		if (i > 0)
			HIST_ADVANCE(",");

		/* JSON-encode: escape quotes in value for safety */
		HIST_ADVANCE("{\"rev\":%llu,\"value\":\"",
			(unsigned long long)nats_dl.kvEntry_Revision(e));

		/* JSON string escape.  '"' and '\' get a backslash; control chars
		 * (< 0x20) are NOT legal raw in a JSON string and would produce
		 * malformed output, so escape them as \u00xx.  The direct
		 * buf[pos++] writes bypass snprintf bounds checking; a \u00xx
		 * escape needs 6 bytes plus the closing '"}' + NUL, so keep 9
		 * bytes of headroom. */
		int j;
		static const char _hex[] = "0123456789abcdef";
		for (j = 0; eval && j < eval_len && pos < buf_size - 9; j++) {
			unsigned char vc = (unsigned char)eval[j];
			if (vc == '"' || vc == '\\') {
				buf[pos++] = '\\';
				buf[pos++] = (char)vc;
			} else if (vc < 0x20) {
				buf[pos++] = '\\';
				buf[pos++] = 'u';
				buf[pos++] = '0';
				buf[pos++] = '0';
				buf[pos++] = _hex[vc >> 4];
				buf[pos++] = _hex[vc & 0x0f];
			} else {
				buf[pos++] = (char)vc;
			}
		}

		HIST_ADVANCE("\"}");
	}

	HIST_ADVANCE("]");
#undef HIST_ADVANCE

	/* the 8 KB clamp used to truncate SILENTLY -- the script
	 * then parses an incomplete (often malformed) JSON array with no
	 * hint why.  Rate-limited WARN + per-call DBG. */
	if (i < entry_count)
		hist_trunc = 1;
	if (hist_trunc) {
		static time_t rl_trunc;
		if (nats_rl_pass(&rl_trunc, time(NULL), 30)) {
			char _rk[NATS_REDACT_KEY_BUF];
			nats_redact_key(key_buf, _rk, sizeof(_rk));
			LM_WARN("kv_history('%s'): history JSON exceeds "
				"NATS_HISTORY_BUF (%d bytes) -- result truncated "
				"at %d/%d entries (repeats suppressed for 30s)\n",
				_rk, NATS_HISTORY_BUF, i, entry_count);
		}
		LM_DBG("kv_history('%s'): truncated at %d/%d entries\n",
			key_buf, i, entry_count);
	}

	nats_dl.kvEntryList_Destroy(&list);

	/* set result variable */
	memset(&val, 0, sizeof(val));
	val.flags = PV_VAL_STR;
	val.rs.s = buf;
	val.rs.len = pos;
	if (pv_set_value(msg, result_var, 0, &val) < 0) {
		LM_ERR("failed to set history pvar — script would read a stale "
			"value as this key's history\n");
		pkg_free(buf);
		return -1;
	}
	pkg_free(buf);

	LM_DBG("kv_history for '%s': %d entries, %d bytes JSON\n",
		key_buf, entry_count, pos);
	return 1;
}

/* ================================================================== */
/*          Script functions: nats_kv_get / put / update / delete     */
/* ================================================================== */

/**
 * Get a KV entry's value and optionally its revision number.
 *
 * Script usage:
 *   nats_kv_get("opensips", "asr.model", $var(val), $var(rev));
 *   nats_kv_get("opensips", "asr.model", $var(val));  # rev is optional
 *
 * Returns:
 *   1  success (value and optionally revision stored)
 *  -1  error
 *  -2  key not found
 */
int w_nats_kv_get(struct sip_msg *msg, str *bucket, str *key,
                  pv_spec_t *value_var, pv_spec_t *rev_var)
{
	kvStore *kv;
	kvEntry *entry = NULL;
	natsStatus s;
	char bucket_buf[NATS_NATIVE_KEY_BUF];
	char key_buf[NATS_NATIVE_KEY_BUF];
	pv_value_t val;

	if (!bucket || !key || !value_var) {
		LM_ERR("null parameter\n");
		return -1;
	}
	if (validate_kv_key(key) < 0)
		return -1;

	if (nats_str_to_buf(bucket, bucket_buf, sizeof(bucket_buf)) < 0)
		return -1;
	if (nats_str_to_buf(key, key_buf, sizeof(key_buf)) < 0)
		return -1;

	/* Fast-fail when the broker is down: nats_pool_get_kv() + kvStore_*
	 * on a disconnected pool blocks the SIP worker and can hit cnats's
	 * "free(): invalid pointer" reconnect race. */
	if (!nats_pool_is_connected()) {
		nats_cdb_disconnected_warn("KV operation");
		LM_DBG("NATS disconnected — KV operation deferred (fast-fail)\n");
		return -1;
	}
	kv = nats_pool_get_kv(bucket_buf[0] ? bucket_buf : kv_bucket,
		kv_replicas, kv_history, (int64_t)kv_ttl);
	if (!kv) {
		LM_ERR("failed to get KV store for bucket '%s'\n",
			bucket_buf[0] ? bucket_buf : kv_bucket);
		return -1;
	}

	s = nats_dl.kvStore_Get(&entry, kv, key_buf);
	if (s == NATS_NOT_FOUND) {
		LM_DBG("key '%s' not found\n", key_buf);
		return -2;
	}
	if (s != NATS_OK) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key_buf, _rk, sizeof(_rk));
		LM_ERR("kvStore_Get failed for '%s': %s\n",
			_rk, NATS_ERR_TEXT(s));
		return -1;
	}

	/* Copy the value out of the kvEntry into worker-local memory before
	 * destroying the entry — defensive copy-before-destroy pattern.
	 * Every current OpenSIPS pvar setter copies PV_VAL_STR data, so the
	 * existing inline use was safe today, but the explicit copy keeps
	 * us robust if any future module-defined pvar setter forgets to. */
	{
		const char *entry_val = nats_dl.kvEntry_ValueString(entry);
		int entry_len = nats_dl.kvEntry_ValueLen(entry);
		uint64_t rev = nats_dl.kvEntry_Revision(entry);
		char *value_copy = pkg_malloc(entry_len + 1);
		if (!value_copy) {
			LM_ERR("no more pkg memory for kv value (%d bytes)\n",
				entry_len);
			nats_dl.kvEntry_Destroy(entry);
			return -1;
		}
		memcpy(value_copy, entry_val, entry_len);
		value_copy[entry_len] = '\0';
		nats_dl.kvEntry_Destroy(entry);
		entry = NULL;

		/* set value pvar */
		memset(&val, 0, sizeof(val));
		val.flags = PV_VAL_STR;
		val.rs.s = value_copy;
		val.rs.len = entry_len;
		if (pv_set_value(msg, value_var, 0, &val) < 0) {
			char _rk[NATS_REDACT_KEY_BUF];
			nats_redact_key(key_buf, _rk, sizeof(_rk));
			LM_ERR("failed to set value pvar — script would read a "
				"stale value as key '%s'\n", _rk);
			pkg_free(value_copy);
			return -1;
		}

		/* set revision pvar (optional)
		 *
		 * Set both PV_VAL_STR and PV_VAL_INT so the rev can drive a
		 * subsequent nats_kv_update() — that wrapper takes
		 * CMD_PARAM_INT, and core's get_cmd_fixups() rejects script
		 * vars that lack PV_VAL_INT with "Variable in param [N] is not
		 * an integer" (mod_fix.c:366-370).  Without the int flag CAS
		 * is unusable from script.
		 *
		 * Truncation: NATS revisions are uint64; OpenSIPS script ints
		 * are 32-bit.  In practice INT_MAX revisions per key is many
		 * decades of updates; we warn if we ever cross it. */
		if (rev_var) {
			char rev_buf[24];
			int rev_buf_len = snprintf(rev_buf, sizeof(rev_buf), "%llu",
				(unsigned long long)rev);
			if (rev > (uint64_t)INT_MAX) {
				LM_WARN("KV revision %llu for '%s' exceeds INT_MAX; "
					"script var will receive a truncated int — CAS using "
					"this var will fail\n",
					(unsigned long long)rev, key_buf);
			}
			memset(&val, 0, sizeof(val));
			/* PV_TYPE_INT tells pv_set_scriptvar to store the var as int
			 * (avp_val.n); without it the setter falls back to str storage
			 * and the next read will not restore PV_VAL_INT, so CAS via
			 * nats_kv_update($var(rev)) is rejected at fixup time with
			 * "Variable in param [N] is not an integer". */
			val.flags = PV_VAL_STR | PV_VAL_INT | PV_TYPE_INT;
			val.rs.s = rev_buf;
			val.rs.len = rev_buf_len;
			val.ri = (int)rev;
			if (pv_set_value(msg, rev_var, 0, &val) < 0) {
				LM_ERR("failed to set revision pvar — a CAS "
					"update from this rev would be stale\n");
				pkg_free(value_copy);
				return -1;
			}
		}

		LM_DBG("nats_kv_get '%s' = '%.*s' (rev=%llu)\n",
			key_buf, entry_len, value_copy,
			(unsigned long long)rev);

		pkg_free(value_copy);
	}
	return 1;
}

/**
 * Unconditional write to KV store.
 *
 * Script usage:
 *   nats_kv_put("opensips", "call.$ci.state", "recording");
 *
 * Returns:
 *   1  success
 *  -1  error
 */
int w_nats_kv_put(struct sip_msg *msg, str *bucket, str *key, str *value)
{
	kvStore *kv;
	natsStatus s;
	uint64_t rev;
	char bucket_buf[NATS_NATIVE_KEY_BUF];
	char key_buf[NATS_NATIVE_KEY_BUF];

	if (!bucket || !key || !value) {
		LM_ERR("null parameter\n");
		return -1;
	}
	if (validate_kv_key(key) < 0)
		return -1;

	if (nats_str_to_buf(bucket, bucket_buf, sizeof(bucket_buf)) < 0)
		return -1;
	if (nats_str_to_buf(key, key_buf, sizeof(key_buf)) < 0)
		return -1;

	/* Fast-fail when the broker is down: nats_pool_get_kv() + kvStore_*
	 * on a disconnected pool blocks the SIP worker and can hit cnats's
	 * "free(): invalid pointer" reconnect race.  Checked BEFORE the value
	 * copy — a bare return after the copy would
	 * leak the heap buffer on every call for the whole outage. */
	if (!nats_pool_is_connected()) {
		nats_cdb_disconnected_warn("KV operation");
		LM_DBG("NATS disconnected — KV operation deferred (fast-fail)\n");
		return -1;
	}

	kv = nats_pool_get_kv(bucket_buf[0] ? bucket_buf : kv_bucket,
		kv_replicas, kv_history, (int64_t)kv_ttl);
	if (!kv) {
		LM_ERR("failed to get KV store for bucket '%s'\n",
			bucket_buf[0] ? bucket_buf : kv_bucket);
		return -1;
	}

	/* length-aware write: the value travels as (ptr,len)
	 * uncopied -- the old NUL-termination copy (stack, or a pkg alloc
	 * per >4 KB value) fed kvStore_PutString, which would also
	 * silently truncate an embedded-NUL value. */
	s = nats_dl.kvStore_Put(&rev, kv, key_buf,
		(value->s && value->len > 0) ? value->s : NULL,
		value->len > 0 ? value->len : 0);
	if (s != NATS_OK) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key_buf, _rk, sizeof(_rk));
		LM_ERR("kvStore_Put failed for '%s': %s\n",
			_rk, NATS_ERR_TEXT(s));
		return -1;
	}

	LM_DBG("nats_kv_put '%s' rev=%llu\n", key_buf, (unsigned long long)rev);
	return 1;
}

/* The connection record of nats_kv_update() for a bucket: it remembers whether
 * the bucket takes an expiry per key.  One per bucket and process, kept. */
static nats_cachedb_con *kv_script_con(const char *bucket)
{
	static struct script_con {
		nats_cachedb_con con;
		struct script_con *next;
	} *cons;
	struct script_con *c;

	for (c = cons; c; c = c->next)
		if (!strcmp(c->con.bucket_buf, bucket))
			return &c->con;
	if (strlen(bucket) >= sizeof c->con.bucket_buf) {
		LM_ERR("bucket name too long: '%s'\n", bucket);
		return NULL;
	}
	c = pkg_malloc(sizeof *c);
	if (!c) {
		LM_ERR("no more pkg memory\n");
		return NULL;
	}
	memset(c, 0, sizeof *c);
	strcpy(c->con.bucket_buf, bucket);
	c->con.bucket_name = c->con.bucket_buf;
	c->next = cons;
	cons = c;
	return &c->con;
}

/* The key was not created, and there seems to be none: a replica that is behind,
 * a create that is not committed yet, or another refusal.  libnats does not tell
 * them apart, the server's code does: so once more, without libnats' KV layer. */
static enum ttl_outcome kv_create_again(jsCtx *js, nats_cachedb_con *ncon,
	const char *key, const str *value, uint64_t *rev)
{
	char subj[NATS_NATIVE_KEY_BUF + 160];
	natsMsg *m = NULL;
	jsPubAck *pa = NULL;
	jsErrCode je = 0;
	jsPubOptions o;
	natsStatus s;

	if (!js || nats_kv_key_to_subject(ncon->bucket_name, key, subj,
			sizeof subj) < 0 || nats_dl.natsMsg_Create(&m, subj, NULL,
			(value->s && value->len > 0) ? value->s : NULL,
			value->len > 0 ? value->len : 0) != NATS_OK)
		return TTL_FAIL_SAVE;
	nats_dl.jsPubOptions_Init(&o);
	o.ExpectNoMessage = true;
	s = nats_dl.js_PublishMsg(&pa, js, m, &o, &je);
	if (s == NATS_OK && pa)
		*rev = pa->Sequence;
	nats_dl.jsPubAck_Destroy(pa);
	nats_dl.natsMsg_Destroy(m);
	return s == NATS_OK ? TTL_DONE : cdbn_ttl_classify(TTL_PUB_JS_ERR, je);
}

/**
 * Conditional (CAS) write to KV store.  The key keeps the time it has left;
 * with revision 0 it must not exist.
 *
 * Script usage:
 *   nats_kv_get("opensips", "key", $var(val), $var(rev));
 *   # ... modify $var(val) ...
 *   nats_kv_update("opensips", "key", $var(new_val), $var(rev));
 *   # returns -2 on revision mismatch (concurrent update)
 *
 * Returns:
 *   1  success (CAS succeeded)
 *  -1  error
 *  -2  revision mismatch (caller should retry)
 */
int w_nats_kv_update(struct sip_msg *msg, str *bucket, str *key,
                     str *value, int *expected_rev)
{
	nats_cachedb_con *ncon;
	uint64_t new_rev = 0;
	int64_t left = 0;
	char bucket_buf[NATS_NATIVE_KEY_BUF];
	char key_buf[NATS_NATIVE_KEY_BUF];
	int rc;

	if (!bucket || !key || !value || !expected_rev) {
		LM_ERR("null parameter\n");
		return -1;
	}
	if (*expected_rev < 0) {
		LM_ERR("nats_kv_update: %d is no revision\n", *expected_rev);
		return -1;
	}
	if (validate_kv_key(key) < 0)
		return -1;

	if (nats_str_to_buf(bucket, bucket_buf, sizeof(bucket_buf)) < 0)
		return -1;
	if (nats_str_to_buf(key, key_buf, sizeof(key_buf)) < 0)
		return -1;

	/* fails fast when the broker is down */
	ncon = kv_script_con(bucket_buf[0] ? bucket_buf : kv_bucket);
	if (!ncon || nats_con_refresh_kv(ncon) < 0)
		return -1;

	/* a write without a TTL would clear the expiry of the key */
	if (*expected_rev > 0) {
		rc = nats_con_key_ttl(ncon, 0);
		if (rc > 0)
			rc = nats_key_ttl_left(ncon, key_buf, (uint64_t)*expected_rev,
				&left);
		if (rc) {
			LM_DBG("'%s' is not at revision %d, or no answer (%d)\n",
				key_buf, *expected_rev, rc);
			return rc > 0 ? -2 : -1;
		}
	}
	if (left > 0) {
		jsErrCode je;
		natsStatus s = nats_put_expiring(ncon, key_buf,
			(value->s && value->len > 0) ? value->s : NULL,
			value->len > 0 ? value->len : 0, left,
			(uint64_t)*expected_rev, &new_rev, &je);

		if (s != NATS_OK && cdbn_ttl_classify(TTL_PUB_JS_ERR, je) == TTL_RETRY)
			return -2;
		if (s != NATS_OK) {
			char _rk[NATS_REDACT_KEY_BUF];
			nats_redact_key(key_buf, _rk, sizeof(_rk));
			LM_ERR("kv update CAS failed for '%s': %s (jsErrCode %d)\n",
				_rk, NATS_ERR_TEXT(s), je);
			return -1;
		}
		return 1;
	}

	/* Route the CAS through nats_kv_put_row (js_PublishMsg with
	 * ExpectLastSubjectSeq == *expected_rev -- byte-for-byte the optimistic
	 * check kvStore_UpdateString(rev) performs) rather than
	 * kvStore_UpdateString itself.  js_PublishMsg returns the numeric
	 * jsErrCode inline, so we can distinguish a genuine revision conflict
	 * (TTL_RETRY -> -2, the caller re-reads and retries) from a
	 * generic/transient failure (-1, not retryable).  The old path collapsed
	 * every NATS_ERR into -2, so a script CAS loop could spin on a
	 * non-retryable error.  Revision 0: created, if there is no such key. */
	{
		jsCtx *js = nats_pool_get_js();
		/* the value rides (ptr,len) into the CAS write
		 * uncopied -- nats_kv_put_row is length-aware end to end. */
		enum ttl_outcome o = nats_kv_put_row(js, ncon->kv,
			ncon->bucket_name, key_buf,
			(value->s && value->len > 0) ? value->s : NULL,
			value->len > 0 ? value->len : 0,
			/*got_entry=*/*expected_rev > 0, (uint64_t)*expected_rev,
			&new_rev);

		/* libnats gives one status for a key that exists and for any other
		 * refusal of the server */
		if (o == TTL_RETRY && *expected_rev == 0) {
			kvEntry *e = NULL;

			if (nats_dl.kvStore_Get(&e, ncon->kv, key_buf) == NATS_OK)
				nats_dl.kvEntry_Destroy(e);
			else
				o = kv_create_again(js, ncon, key_buf, value, &new_rev);
		}
		if (o == TTL_RETRY) {
			LM_DBG("CAS mismatch for '%s' (expected rev %d)\n",
				key_buf, *expected_rev);
			rc = -2;
			goto out;
		}
		if (o != TTL_DONE) {
			char _rk[NATS_REDACT_KEY_BUF];
			nats_redact_key(key_buf, _rk, sizeof(_rk));
			LM_ERR("kv update CAS failed for '%s' (outcome %d)\n",
				_rk, (int)o);
			rc = -1;
			goto out;
		}
	}

	LM_DBG("nats_kv_update '%s' rev=%llu (was %d)\n",
		key_buf, (unsigned long long)new_rev, *expected_rev);
	rc = 1;
out:
	return rc;
}

/**
 * Delete a key from the KV store.
 *
 * Script usage:
 *   nats_kv_delete("opensips", "call.$ci.state");
 *
 * Returns:
 *   1  success
 *  -1  error
 */
int w_nats_kv_delete(struct sip_msg *msg, str *bucket, str *key)
{
	kvStore *kv;
	natsStatus s;
	char bucket_buf[NATS_NATIVE_KEY_BUF];
	char key_buf[NATS_NATIVE_KEY_BUF];

	if (!bucket || !key) {
		LM_ERR("null parameter\n");
		return -1;
	}
	if (validate_kv_key(key) < 0)
		return -1;

	if (nats_str_to_buf(bucket, bucket_buf, sizeof(bucket_buf)) < 0)
		return -1;
	if (nats_str_to_buf(key, key_buf, sizeof(key_buf)) < 0)
		return -1;

	/* Fast-fail when the broker is down: nats_pool_get_kv() + kvStore_*
	 * on a disconnected pool blocks the SIP worker and can hit cnats's
	 * "free(): invalid pointer" reconnect race. */
	if (!nats_pool_is_connected()) {
		nats_cdb_disconnected_warn("KV operation");
		LM_DBG("NATS disconnected — KV operation deferred (fast-fail)\n");
		return -1;
	}
	kv = nats_pool_get_kv(bucket_buf[0] ? bucket_buf : kv_bucket,
		kv_replicas, kv_history, (int64_t)kv_ttl);
	if (!kv) {
		LM_ERR("failed to get KV store for bucket '%s'\n",
			bucket_buf[0] ? bucket_buf : kv_bucket);
		return -1;
	}

	s = nats_dl.kvStore_Delete(kv, key_buf);
	if (s != NATS_OK) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key_buf, _rk, sizeof(_rk));
		LM_ERR("kvStore_Delete failed for '%s': %s\n",
			_rk, NATS_ERR_TEXT(s));
		return -1;
	}

	LM_DBG("nats_kv_delete '%s'\n", key_buf);
	return 1;
}

/**
 * Read only the revision number of a KV key (lightweight check).
 *
 * Script usage:
 *   nats_kv_revision("opensips", "asr.model", $var(rev));
 *
 * Returns:
 *   1  success (revision stored)
 *  -1  error
 *  -2  key not found
 */
int w_nats_kv_revision(struct sip_msg *msg, str *bucket, str *key,
                       pv_spec_t *rev_var)
{
	kvStore *kv;
	kvEntry *entry = NULL;
	natsStatus s;
	char bucket_buf[NATS_NATIVE_KEY_BUF];
	char key_buf[NATS_NATIVE_KEY_BUF];
	pv_value_t val;

	if (!bucket || !key || !rev_var) {
		LM_ERR("null parameter\n");
		return -1;
	}
	if (validate_kv_key(key) < 0)
		return -1;

	if (nats_str_to_buf(bucket, bucket_buf, sizeof(bucket_buf)) < 0)
		return -1;
	if (nats_str_to_buf(key, key_buf, sizeof(key_buf)) < 0)
		return -1;

	/* Fast-fail when the broker is down: nats_pool_get_kv() + kvStore_*
	 * on a disconnected pool blocks the SIP worker and can hit cnats's
	 * "free(): invalid pointer" reconnect race. */
	if (!nats_pool_is_connected()) {
		nats_cdb_disconnected_warn("KV operation");
		LM_DBG("NATS disconnected — KV operation deferred (fast-fail)\n");
		return -1;
	}
	kv = nats_pool_get_kv(bucket_buf[0] ? bucket_buf : kv_bucket,
		kv_replicas, kv_history, (int64_t)kv_ttl);
	if (!kv) {
		LM_ERR("failed to get KV store for bucket '%s'\n",
			bucket_buf[0] ? bucket_buf : kv_bucket);
		return -1;
	}

	s = nats_dl.kvStore_Get(&entry, kv, key_buf);
	if (s == NATS_NOT_FOUND) {
		LM_DBG("key '%s' not found\n", key_buf);
		return -2;
	}
	if (s != NATS_OK) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key_buf, _rk, sizeof(_rk));
		LM_ERR("kvStore_Get failed for '%s': %s\n",
			_rk, NATS_ERR_TEXT(s));
		return -1;
	}

	uint64_t rev = nats_dl.kvEntry_Revision(entry);
	char rev_buf[24];
	int rev_buf_len;
	nats_dl.kvEntry_Destroy(entry);

	rev_buf_len = snprintf(rev_buf, sizeof(rev_buf), "%llu",
		(unsigned long long)rev);
	if (rev > (uint64_t)INT_MAX) {
		LM_WARN("KV revision %llu for '%s' exceeds INT_MAX; "
			"script var will receive a truncated int — CAS using "
			"this var will fail\n",
			(unsigned long long)rev, key_buf);
	}
	memset(&val, 0, sizeof(val));
	/* See the matching block in w_nats_kv_get for the rationale on
	 * PV_TYPE_INT — without it pv_set_scriptvar stores the var as a
	 * string and a subsequent CMD_PARAM_INT read fails. */
	val.flags = PV_VAL_STR | PV_VAL_INT | PV_TYPE_INT;
	val.rs.s = rev_buf;
	val.rs.len = rev_buf_len;
	val.ri = (int)rev;
	if (pv_set_value(msg, rev_var, 0, &val) < 0) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key_buf, _rk, sizeof(_rk));
		LM_ERR("failed to set revision pvar — script would read a "
			"stale revision for key '%s'\n", _rk);
		return -1;
	}

	LM_DBG("nats_kv_revision '%s' = %llu\n",
		key_buf, (unsigned long long)rev);
	return 1;
}

/* ================================================================== */
/*                     cachedb raw_query                              */
/* ================================================================== */

/* Forward declarations for raw_query sub-commands */
static int raw_kv_keys(kvStore *kv, cdb_raw_entry ***reply,
                       int expected_kv_no, int *reply_no);
static int raw_kv_purge(kvStore *kv, const char *key);
static int raw_kv_bucket_info(kvStore *kv, cdb_raw_entry ***reply,
                              int expected_kv_no, int *reply_no);

/**
 * nats_cache_raw_query_impl() — Dispatch raw NATS-specific commands.
 *
 * Implements the cachedb raw_query callback, providing a text-based command
 * interface for NATS operations that do not map to standard cachedb verbs.
 * The command string is tokenized with strtok_r (up to 3 space-delimited
 * tokens, any more is an error) and dispatched to the appropriate handler.
 *
 * Supported commands:
 *   "KV KEYS"              - list all keys in the bucket (raw_kv_keys)
 *   "KV PURGE <key>"       - purge all revisions of a key (raw_kv_purge)
 *   "KV BUCKET INFO"       - return bucket statistics (raw_kv_bucket_info)
 *   "STREAM INFO <name>"   - placeholder (not implemented)
 *   "STREAM PURGE <name>"  - placeholder (not implemented)
 *
 * Returns: 0 on success, -1 on error.
 */
int nats_cache_raw_query_impl(cachedb_con *con, str *attr,
                              cdb_raw_entry ***reply, int expected_kv_no,
                              int *reply_no)
{
	nats_cachedb_con *ncon;
	char cmd_buf[NATS_RAW_CMD_BUF];
	char *tok1, *tok2, *tok3, *extra, *saveptr;

	/* Zero the out-params FIRST so every failure return below leaves
	 * them deterministic -- the API contract does not require callers
	 * to pre-initialize them, and a -1 with garbage *reply_no / *reply
	 * is a latent crash in any caller that checks them before rc (see
	 * the matching cdb_res_init fix in nats_cache_query). */
	if (reply)
		*reply = NULL;
	if (reply_no)
		*reply_no = 0;

	if (!con || !attr || !attr->s || attr->len <= 0) {
		LM_ERR("null or empty raw_query command\n");
		return -1;
	}

	ncon = (nats_cachedb_con *)con->data;
	if (!ncon) {
		LM_ERR("null NATS connection\n");
		return -1;
	}
	/* Fast-fail on a down broker and refresh the KV handle after a
	 * reconnect; otherwise this op blocks the worker during an outage and
	 * can reuse a destroyed handle after reconnect (see nats_con_refresh_kv). */
	if (nats_con_refresh_kv(ncon) < 0 || !ncon->kv) {
		LM_DBG("NATS unavailable — operation deferred (fast-fail)\n");
		return -1;
	}

	if (nats_str_to_buf(attr, cmd_buf, sizeof(cmd_buf)) < 0)
		return -1;

	/* Tokenize the command string using strtok_r (reentrant).  We parse
	 * up to 3 space/tab-delimited tokens from the local cmd_buf copy.
	 * strtok_r modifies cmd_buf in place, inserting NUL terminators.
	 * tok1 = command group (e.g. "KV"), tok2 = sub-command (e.g. "KEYS"),
	 * tok3 = optional argument (e.g. key name for PURGE). */
	tok1 = strtok_r(cmd_buf, " \t", &saveptr);
	tok2 = strtok_r(NULL, " \t", &saveptr);
	tok3 = strtok_r(NULL, " \t", &saveptr);

	if (!tok1) {
		LM_ERR("empty raw_query command\n");
		return -1;
	}
	extra = strtok_r(NULL, " \t", &saveptr);
	if (tok2 && !extra && strcasecmp(tok2, "KEYS") == 0)
		extra = tok3;
	if (extra) {
		LM_ERR("raw_query: '%s %s' does not take '%s'\n", tok1, tok2, extra);
		return -1;
	}

	if (strcasecmp(tok1, "KV") == 0) {
		if (!tok2) {
			LM_ERR("KV sub-command missing\n");
			return -1;
		}

		if (strcasecmp(tok2, "KEYS") == 0) {
			return raw_kv_keys(ncon->kv, reply, expected_kv_no,
				reply_no);
		}

		if (strcasecmp(tok2, "PURGE") == 0) {
			if (!tok3) {
				LM_ERR("KV PURGE requires a key argument\n");
				return -1;
			}
			return raw_kv_purge(ncon->kv, tok3);
		}

		if (strcasecmp(tok2, "BUCKET") == 0) {
			if (tok3 && strcasecmp(tok3, "INFO") == 0) {
				return raw_kv_bucket_info(ncon->kv, reply,
					expected_kv_no, reply_no);
			}
			LM_ERR("unknown KV BUCKET sub-command: %s\n",
				tok3 ? tok3 : "(none)");
			return -1;
		}

		LM_ERR("unknown KV sub-command: %s\n", tok2);
		return -1;
	}

	if (strcasecmp(tok1, "STREAM") == 0) {
		LM_ERR("STREAM commands not yet implemented (got: STREAM %s %s)\n",
			tok2 ? tok2 : "", tok3 ? tok3 : "");
		return -1;
	}

	LM_ERR("unknown raw_query command: %s\n", tok1);
	return -1;
}

/* the columns that a command does not fill are read as null */
static cdb_raw_entry *raw_row(int ncols)
{
	cdb_raw_entry *row = pkg_malloc(ncols * sizeof *row);
	int i;

	if (!row)
		return NULL;
	memset(row, 0, ncols * sizeof *row);
	for (i = 0; i < ncols; i++)
		row[i].type = CDB_NULL;
	return row;
}

/* a script integer has 32 bits: a larger number is given as a string.  Returns
 * 0, or -1 without memory. */
static int raw_set_number(cdb_raw_entry *e, int64_t n)
{
	char buf[INT2STR_MAX_LEN + 1];

	if (n >= INT_MIN && n <= INT_MAX) {
		e->type = CDB_INT32;
		e->val.n = (int)n;
		return 0;
	}
	e->val.s.len = snprintf(buf, sizeof buf, "%lld", (long long)n);
	e->val.s.s = pkg_malloc(e->val.s.len);
	if (!e->val.s.s)
		return -1;
	memcpy(e->val.s.s, buf, e->val.s.len);
	e->type = CDB_STR;
	return 0;
}

/**
 * raw_kv_keys() — List all keys in the NATS KV bucket.
 *
 * Calls nats_dl.kvStore_Keys() to enumerate every key in the bucket, then builds
 * a cdb_raw_entry result set with one row per key.  Each row contains a
 * single CDB_STR column holding the key name.  The caller (cachedb core)
 * owns the returned memory and is responsible for freeing it.
 *
 * Returns: 0 on success (even if bucket is empty), -1 on error.
 */
static int raw_kv_keys(kvStore *kv, cdb_raw_entry ***reply,
                       int expected_kv_no, int *reply_no)
{
	kvKeysList keys;
	kvWatchOptions wo;
	natsStatus s;
	cdb_raw_entry **rows;
	int i, key_count;
	int ncols_per_row;

	memset(&keys, 0, sizeof(keys));
	s = nats_dl.kvStore_Keys(&keys, kv,
		list_opts(&wo, NATS_KV_LIST_TIMEOUT_MS));

	if (s == NATS_NOT_FOUND) {
		/* empty bucket */
		if (reply_no)
			*reply_no = 0;
		return 0;
	}
	if (s != NATS_OK) {
		LM_ERR("kvStore_Keys failed: %s\n", NATS_ERR_TEXT(s));
		return -1;
	}

	key_count = keys.Count;

	if (key_count <= 0) {
		nats_dl.kvKeysList_Destroy(&keys);
		if (reply_no)
			*reply_no = 0;
		return 0;
	}

	/* The cachedb core frees expected_kv_no columns per row, so each row
	 * MUST have at least that many cdb_raw_entry slots -- allocating only
	 * the single column we fill leaves the core's free loop reading past
	 * the row (OOB free) when the caller asked for more columns. */
	ncols_per_row = (expected_kv_no >= 1) ? expected_kv_no : 1;

	/* Allocate the cdb_raw_entry reply array.  The cachedb core expects
	 * a two-level allocation: an array of row pointers (rows[]), where
	 * each row is a separately allocated array of cdb_raw_entry structs
	 * (one per column).  For KV KEYS we have 1 column per row.  Each
	 * string value gets its own pkg_malloc'd buffer that the cachedb
	 * core will free after consuming the results. */
	rows = pkg_malloc(key_count * sizeof(cdb_raw_entry *));
	if (!rows) {
		LM_ERR("no more pkg memory for keys reply\n");
		nats_dl.kvKeysList_Destroy(&keys);
		return -1;
	}

	/* Iterate over kvKeysList: keys.Keys[i] is a C string owned by
	 * the NATS client library.  We must copy each key before calling
	 * nats_dl.kvKeysList_Destroy() which frees the underlying storage. */
	for (i = 0; i < key_count; i++) {
		rows[i] = raw_row(ncols_per_row);
		if (!rows[i]) {
			LM_ERR("no more pkg memory for key entry %d\n", i);
			/* free what we allocated so far */
			int j;
			for (j = 0; j < i; j++)
				pkg_free(rows[j]);
			pkg_free(rows);
			nats_dl.kvKeysList_Destroy(&keys);
			return -1;
		}
		rows[i][0].type = CDB_STR;
		int klen = strlen(keys.Keys[i]);
		rows[i][0].val.s.s = pkg_malloc(klen + 1);
		if (!rows[i][0].val.s.s) {
			LM_ERR("no more pkg memory for key string %d\n", i);
			pkg_free(rows[i]);
			int j;
			for (j = 0; j < i; j++) {
				if (rows[j][0].val.s.s)
					pkg_free(rows[j][0].val.s.s);
				pkg_free(rows[j]);
			}
			pkg_free(rows);
			nats_dl.kvKeysList_Destroy(&keys);
			return -1;
		}
		memcpy(rows[i][0].val.s.s, keys.Keys[i], klen);
		rows[i][0].val.s.s[klen] = '\0';
		rows[i][0].val.s.len = klen;
	}

	nats_dl.kvKeysList_Destroy(&keys);

	if (reply)
		*reply = rows;
	if (reply_no)
		*reply_no = key_count;

	LM_DBG("KV KEYS returned %d keys\n", key_count);
	return 0;
}

/**
 * raw_kv_purge() — Purge all revisions of a key from the NATS KV bucket.
 *
 * Removes the key and all of its historical revisions from the underlying
 * JetStream stream.  This is a destructive operation — purged data cannot
 * be recovered.  The operation is idempotent: purging a non-existent key
 * returns success (0).
 *
 * Returns: 0 on success, -1 on error.
 */
static int raw_kv_purge(kvStore *kv, const char *key)
{
	natsStatus s;
	str key_s;

	/* Reject wildcards ('*'/'>') and other illegal tokens before Purge: a
	 * wildcard key would purge EVERY matching entry (a mass delete). */
	key_s.s = (char *)key;
	key_s.len = key ? (int)strlen(key) : 0;
	if (validate_kv_key(&key_s) < 0) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key, _rk, sizeof(_rk));
		LM_ERR("KV PURGE: refusing invalid/wildcard key '%s'\n", _rk);
		return -1;
	}

	s = nats_dl.kvStore_Purge(kv, key, NULL);
	if (s == NATS_NOT_FOUND) {
		LM_DBG("KV PURGE: key '%s' not found\n", key);
		return 0; /* idempotent */
	}
	if (s != NATS_OK) {
		char _rk[NATS_REDACT_KEY_BUF];
		nats_redact_key(key, _rk, sizeof(_rk));
		LM_ERR("kvStore_Purge failed for key '%s': %s\n",
			_rk, NATS_ERR_TEXT(s));
		return -1;
	}

	LM_DBG("KV PURGE: purged key '%s'\n", key);
	return 0;
}

/**
 * raw_kv_bucket_info() — Return bucket statistics as a JSON-like result set.
 *
 * Queries the NATS KV bucket status and returns a single-row result with
 * six columns describing the bucket configuration and usage:
 *   col 0: bucket name (CDB_STR)
 *   col 1: number of live values
 *   col 2: max history depth per key
 *   col 3: TTL in seconds (converted from NATS nanoseconds)
 *   col 4: replica count
 *   col 5: total bytes stored
 * The numbers are CDB_INT32, or CDB_STR when they do not fit.
 *
 * Returns: 0 on success, -1 on error.
 */
static int raw_kv_bucket_info(kvStore *kv, cdb_raw_entry ***reply,
                              int expected_kv_no, int *reply_no)
{
	kvStatus *sts = NULL;
	natsStatus s;
	cdb_raw_entry **rows;
	const char *bname;
	int blen, i;

	s = nats_dl.kvStore_Status(&sts, kv);
	if (s != NATS_OK) {
		LM_ERR("kvStore_Status failed: %s\n", NATS_ERR_TEXT(s));
		return -1;
	}

	/* Allocate 1 row.  We fill 6 fixed columns, but the cachedb core frees
	 * expected_kv_no columns per row (free_raw_fetch), so the row MUST have
	 * at least that many cdb_raw_entry slots -- a caller asking for > 6
	 * output vars would otherwise make the core read+free past the row (heap
	 * OOB). */
	int bi_ncols = (expected_kv_no > 6) ? expected_kv_no : 6;
	rows = pkg_malloc(sizeof(cdb_raw_entry *));
	if (!rows) {
		nats_dl.kvStatus_Destroy(sts);
		return -1;
	}
	rows[0] = raw_row(bi_ncols);
	if (!rows[0]) {
		pkg_free(rows);
		nats_dl.kvStatus_Destroy(sts);
		return -1;
	}
	/* col 0: bucket name */
	bname = nats_dl.kvStatus_Bucket(sts);
	blen = bname ? strlen(bname) : 0;
	rows[0][0].type = CDB_STR;
	if (blen > 0) {
		rows[0][0].val.s.s = pkg_malloc(blen);
		if (rows[0][0].val.s.s) {
			memcpy(rows[0][0].val.s.s, bname, blen);
			rows[0][0].val.s.len = blen;
		}
	}

	i = raw_set_number(&rows[0][1], (int64_t)nats_dl.kvStatus_Values(sts)) |
		raw_set_number(&rows[0][2], (int64_t)nats_dl.kvStatus_History(sts)) |
		raw_set_number(&rows[0][3],
			(int64_t)nats_dl.kvStatus_TTL(sts) / 1000000000LL) |
		raw_set_number(&rows[0][4], (int64_t)nats_dl.kvStatus_Replicas(sts)) |
		raw_set_number(&rows[0][5], (int64_t)nats_dl.kvStatus_Bytes(sts));

	nats_dl.kvStatus_Destroy(sts);
	if (i) {
		LM_ERR("no more pkg memory\n");
		free_raw_fetch(rows, bi_ncols, 1);
		return -1;
	}

	if (reply)
		*reply = rows;
	if (reply_no)
		*reply_no = 1;

	LM_DBG("KV BUCKET INFO returned successfully\n");
	return 0;
}

/* ================================================================== */
/*                       Map operations                               */
/* ================================================================== */


/* nats_map_encode() — hex-escape a map key/field component into a single
 * NATS subject token.  Bytes outside the subject-safe set [0-9A-Za-z-_/\]
 * are written as "=HH"; '.' (the separator) and '=' (the escape char) are
 * therefore always escaped, so an encoded component never contains a raw
 * '.' and decodes unambiguously.  Returns the encoded length (excl. NUL),
 * or -1 if the output buffer is too small. */
static int map_char_safe(unsigned char c)
{
	if ((c >= '0' && c <= '9') ||
	    (c >= 'A' && c <= 'Z') ||
	    (c >= 'a' && c <= 'z'))
		return 1;
	switch (c) {
	case '-': case '_': case '/': case '\\':
		return 1;
	}
	return 0;
}

static int nats_map_encode(const char *in, int in_len, char *out, int out_size)
{
	static const char hex[] = "0123456789ABCDEF";
	int i, pos = 0;

	if (in_len < 0)
		return -1;
	for (i = 0; i < in_len; i++) {
		unsigned char c = (unsigned char)in[i];
		if (map_char_safe(c)) {
			if (pos + 1 >= out_size)
				return -1;
			out[pos++] = (char)c;
		} else {
			if (pos + 3 >= out_size)
				return -1;
			out[pos++] = '=';
			out[pos++] = hex[c >> 4];
			out[pos++] = hex[c & 0x0f];
		}
	}
	if (pos >= out_size)
		return -1;
	out[pos] = '\0';
	return pos;
}

static int map_hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	return -1;
}

/* nats_map_decode() — inverse of nats_map_encode().  Returns the decoded
 * length (excl. NUL), or -1 on a malformed escape or overflow. */
static int nats_map_decode(const char *in, int in_len, char *out, int out_size)
{
	int i = 0, pos = 0;

	if (in_len < 0)
		return -1;
	while (i < in_len) {
		char c = in[i];
		if (c == '=') {
			int hi, lo;
			if (i + 2 >= in_len)
				return -1;
			hi = map_hexval(in[i + 1]);
			lo = map_hexval(in[i + 2]);
			if (hi < 0 || lo < 0)
				return -1;
			if (pos + 1 >= out_size)
				return -1;
			out[pos++] = (char)((hi << 4) | lo);
			i += 3;
		} else {
			if (pos + 1 >= out_size)
				return -1;
			out[pos++] = c;
			i++;
		}
	}
	if (pos >= out_size)
		return -1;
	out[pos] = '\0';
	return pos;
}

/*
 * The CacheDB map API, as cachedb_redis defines it and b2b_entities /
 * b2b_logic use it:
 *
 *   map_set(key, subkey, pairs)  set the fields of the map at key (the
 *                                others are kept); a subkey makes key a
 *                                member of the group subkey
 *   map_get(key, res)            one row per map: a single pair named after
 *                                the map key (is_pk) whose value is a dict
 *                                of the fields; key NULL returns every map
 *   map_remove(key, NULL)        delete the map
 *   map_remove(key, subkey)      delete the map and its group membership
 *   map_remove(NULL, subkey)     delete every map of the group
 *
 * Layout in the bucket (both components hex-escaped, see nats_map_encode):
 *
 *   _map.enc(key).enc(field)       one entry per field, so map_set writes
 *                                  fields independently (no read-modify-
 *                                  write); the value is type-tagged:
 *                                  'S' + bytes, 'I' + decimal int32, 'N'
 *   _mapgrp.enc(subkey).enc(key)   group membership
 */
#define NATS_MAP_NS        "_map"
#define NATS_MAP_GROUP_NS  "_mapgrp"
#define NATS_MAP_VAL_STR   'S'
#define NATS_MAP_VAL_INT32 'I'
#define NATS_MAP_VAL_NULL  'N'

/* map_subject() — "ns.enc(a)[.enc(b)]" into out; with b == NULL and
 * wildcard set, "ns.enc(a).>" (or "ns.>" when a is NULL too).  Returns
 * the length, or -1 on an empty component or overflow. */
static int map_subject(char *out, int out_size, const char *ns,
		const str *a, const char *b, int b_len, int wildcard)
{
	int pos, n;

	pos = snprintf(out, out_size, "%s", ns);
	if (pos < 0 || pos >= out_size)
		return -1;
	if (a) {
		if (a->len <= 0 || pos + 1 >= out_size)
			return -1;
		out[pos++] = NATS_MAP_SEP;
		n = nats_map_encode(a->s, a->len, out + pos, out_size - pos);
		if (n < 0)
			return -1;
		pos += n;
	}
	if (b) {
		if (b_len <= 0 || pos + 1 >= out_size)
			return -1;
		out[pos++] = NATS_MAP_SEP;
		n = nats_map_encode(b, b_len, out + pos, out_size - pos);
		if (n < 0)
			return -1;
		pos += n;
	} else if (wildcard) {
		if (pos + 2 >= out_size)
			return -1;
		out[pos++] = NATS_MAP_SEP;
		out[pos++] = '>';
	}
	out[pos] = '\0';
	return pos;
}

#ifdef UNIT_TESTS
int cn_ut_map_encode(const char *in, int in_len, char *out, int out_size)
{ return nats_map_encode(in, in_len, out, out_size); }
int cn_ut_map_decode(const char *in, int in_len, char *out, int out_size)
{ return nats_map_decode(in, in_len, out, out_size); }
int cn_ut_map_subject(char *out, int out_size, const char *ns,
		const str *a, const char *b, int b_len, int wildcard)
{ return map_subject(out, out_size, ns, a, b, b_len, wildcard); }
#endif

/* the keys of a listing (pkg memory): the live ones, sorted, then those of
 * delete markers, sorted too */
struct map_keys {
	char **keys;
	int count;
	int dead;
};

/* one stored message seen by a listing */
struct map_msg {
	char *key;
	uint64_t seq;
	int live;
};

static void map_keys_free(struct map_keys *keys)
{
	int i;

	for (i = 0; i < keys->count + keys->dead; i++)
		pkg_free(keys->keys[i]);
	if (keys->keys)
		pkg_free(keys->keys);
	keys->keys = NULL;
	keys->count = keys->dead = 0;
}

/* by key, then oldest first: the last message of each key ends its run */
static int map_msg_cmp(const void *a, const void *b)
{
	const struct map_msg *x = a, *y = b;
	int c = strcmp(x->key, y->key);

	if (c)
		return c;
	return (x->seq > y->seq) - (x->seq < y->seq);
}

static int map_keycmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

/* map_msg_live() — whether a stored message leaves its key live.  The same
 * reading as nats.c's _getKVOp(): a KV-Operation of DEL or PURGE, or a
 * server marker (MaxAge, Purge, Remove), is a delete; anything else a put. */
static int map_msg_live(natsMsg *msg)
{
	const char *v = NULL;

	if (nats_dl.natsMsgHeader_Get(msg, "KV-Operation", &v) == NATS_OK)
		return strcmp(v, "DEL") && strcmp(v, "PURGE");
	if (nats_dl.natsMsgHeader_Get(msg, "Nats-Marker-Reason", &v) == NATS_OK)
		return strcmp(v, "MaxAge") && strcmp(v, "Purge") && strcmp(v, "Remove");
	return 1;
}

/* map_list_consumer() — the listing for a bucket whose stream does not
 * allow direct gets: kvStore_KeysWithFilters(), which creates an ordered
 * consumer on the bucket. */
static int map_list_consumer(kvStore *kv, const char *filter,
		struct map_keys *out)
{
	const char *filters[1] = { filter };
	kvWatchOptions wo;
	kvKeysList keys;
	natsStatus s;
	int i;

	memset(&keys, 0, sizeof keys);
	s = nats_dl.kvStore_KeysWithFilters(&keys, kv, filters, 1,
		list_opts(&wo, NATS_KV_LIST_TIMEOUT_MS));
	if (s == NATS_NOT_FOUND)
		return 0;
	if (s != NATS_OK) {
		LM_ERR("map: listing '%s' failed: %s\n", filter, NATS_ERR_TEXT(s));
		return -1;
	}
	if (keys.Count > 0) {
		out->keys = pkg_malloc(keys.Count * sizeof(char *));
		if (!out->keys)
			goto oom;
		for (i = 0; i < keys.Count; i++) {
			out->keys[i] = pkg_malloc(strlen(keys.Keys[i]) + 1);
			if (!out->keys[i])
				goto oom;
			strcpy(out->keys[i], keys.Keys[i]);
			out->count++;
		}
		qsort(out->keys, out->count, sizeof(char *), map_keycmp);
	}
	nats_dl.kvKeysList_Destroy(&keys);
	return 0;
oom:
	LM_ERR("no more pkg memory\n");
	nats_dl.kvKeysList_Destroy(&keys);
	map_keys_free(out);
	return -1;
}

/**
 * map_list() — the live keys of the bucket matching filter, sorted.
 *
 * The bucket's messages under the filter are read one by one with direct
 * gets ($JS.API.DIRECT.GET.KV_<bucket>, next_by_subj), the read
 * kvStore_Get() also uses, and the last message of each key says whether
 * it is live.  kvStore_KeysWithFilters() would create a consumer
 * on the bucket: the permission to do so lets a client have the stream
 * delivered to any subject, which a client that may only use its own
 * bucket should not be given.  A stream without direct gets (no
 * responders) is listed through the consumer.
 *
 * Returns 0 (an empty bucket is an empty list), or -1 on a listing error.
 */
static int map_list(nats_cachedb_con *ncon, const char *filter,
		struct map_keys *out)
{
	/* "KV_" bucket and "$KV." bucket "." filter */
	char stream[160], subject[NATS_MAP_KEY_BUF + 160];
	jsDirectGetMsgOptions dg;
	struct map_msg *msgs = NULL, *m;
	natsMsg *msg;
	natsStatus s;
	const char *subj;
	jsCtx *js;
	uint64_t seq = 1;
	int n = 0, size = 0, plen, i, rc = -1;

	memset(out, 0, sizeof *out);
	js = nats_pool_get_js();
	if (!js || !ncon->bucket_name) {
		LM_ERR("map: no JetStream context for listing '%s'\n", filter);
		return -1;
	}
	plen = snprintf(subject, sizeof subject, "$KV.%s.", ncon->bucket_name);
	if (plen < 0 || plen >= (int)sizeof stream ||
			snprintf(subject + plen, sizeof subject - plen, "%s", filter) >=
			(int)sizeof subject - plen ||
			snprintf(stream, sizeof stream, "KV_%s", ncon->bucket_name) >=
			(int)sizeof stream) {
		LM_ERR("map: bucket or filter too long: '%s'\n", filter);
		return -1;
	}

	nats_dl.jsDirectGetMsgOptions_Init(&dg);
	dg.NextBySubject = subject;
	for (;;) {
		dg.Sequence = seq;
		msg = NULL;
		s = nats_dl.js_DirectGetMsg(&msg, js, stream, NULL, &dg);
		if (s == NATS_NOT_FOUND)
			break;
		if (s == NATS_NO_RESPONDERS && n == 0 && seq == 1) {
			LM_DBG("map: stream %s has no direct get, listing '%s' "
				"through a consumer\n", stream, filter);
			return map_list_consumer(ncon->kv, filter, out);
		}
		if (s != NATS_OK) {
			LM_ERR("map: listing '%s' failed: %s\n", filter,
				NATS_ERR_TEXT(s));
			goto done;
		}
		seq = nats_dl.natsMsg_GetSequence(msg) + 1;
		subj = nats_dl.natsMsg_GetSubject(msg);
		if (!subj || strncmp(subj, subject, plen) || !subj[plen]) {
			nats_dl.natsMsg_Destroy(msg);
			continue;
		}
		if (n == size) {
			size = size ? 2 * size : 64;
			m = pkg_realloc(msgs, size * sizeof *msgs);
			if (!m)
				goto oom_msg;
			msgs = m;
		}
		m = &msgs[n];
		m->key = pkg_malloc(strlen(subj + plen) + 1);
		if (!m->key)
			goto oom_msg;
		strcpy(m->key, subj + plen);
		m->seq = seq - 1;
		m->live = map_msg_live(msg);
		n++;
		nats_dl.natsMsg_Destroy(msg);
	}

	if (n > 1)
		qsort(msgs, n, sizeof *msgs, map_msg_cmp);
	out->keys = n ? pkg_malloc(n * sizeof(char *)) : NULL;
	if (n && !out->keys) {
		LM_ERR("no more pkg memory\n");
		goto done;
	}
	/* the last message of a key says what it is: the live from the front, the
	 * dead from the back */
	for (i = 0; i < n; i++) {
		if (i + 1 < n && !strcmp(msgs[i].key, msgs[i + 1].key))
			pkg_free(msgs[i].key);
		else if (msgs[i].live)
			out->keys[out->count++] = msgs[i].key;
		else
			out->keys[n - ++out->dead] = msgs[i].key;
	}
	if (out->dead) {
		memmove(out->keys + out->count, out->keys + n - out->dead,
			out->dead * sizeof(char *));
		qsort(out->keys + out->count, out->dead, sizeof(char *), map_keycmp);
	}
	n = 0;
	rc = 0;
	goto done;

oom_msg:
	LM_ERR("no more pkg memory\n");
	nats_dl.natsMsg_Destroy(msg);
done:
	for (i = 0; i < n; i++)
		pkg_free(msgs[i].key);
	if (msgs)
		pkg_free(msgs);
	return rc;
}

/* map_delete_key() — delete one key of a map or group.
 *
 * The marker of a plain delete stays in a bucket without an age limit, and
 * every listing of all maps reads it.  With map_marker_ttl the server removes
 * the marker.  It is written as a purge, which drops the key's history: at
 * the end of the marker of a delete the value before it would be the last one
 * again.  Without the TTL the key is deleted all the same. */
static natsStatus map_delete_key(nats_cachedb_con *ncon, const char *key)
{
	char subj[NATS_MAP_KEY_BUF + 160];
	natsMsg *m = NULL;
	jsPubAck *pa = NULL;
	jsErrCode je = 0;
	jsPubOptions o;
	natsStatus s;
	int ttl;

	if (nats_map_marker_ttl <= 0)
		return nats_dl.kvStore_Delete(ncon->kv, key);
	ttl = nats_con_key_ttl(ncon, 0);
	if (ttl <= 0) {
		static time_t rl;

		if (ttl == 0 && nats_rl_pass(&rl, time(NULL), 600))
			LM_WARN("bucket '%s' takes no delete marker with a TTL "
				"(map_marker_ttl): the markers of removed maps stay.  It "
				"needs nats-server 2.11 or later and: nats kv edit %s "
				"--marker-ttl %s (repeats suppressed for 10 min)\n",
				ncon->bucket_name, ncon->bucket_name,
				NATS_MARKER_TTL(ncon));
		return nats_dl.kvStore_Delete(ncon->kv, key);
	}
	nats_key_ttl_check_min(ncon, nats_map_marker_ttl);

	if (nats_kv_key_to_subject(ncon->bucket_name, key, subj, sizeof subj) < 0)
		return NATS_INVALID_SUBJECT;
	s = nats_dl.natsMsg_Create(&m, subj, NULL, NULL, 0);
	if (s != NATS_OK)
		return s;
	s = nats_dl.natsMsgHeader_Set(m, NATS_KV_OP_HDR, NATS_KV_OP_PURGE);
	if (s == NATS_OK && !ncon->one_msg)
		s = nats_dl.natsMsgHeader_Set(m, "Nats-Rollup", "sub");
	if (s == NATS_OK) {
		nats_dl.jsPubOptions_Init(&o);
		o.MsgTTL = (int64_t)nats_map_marker_ttl * 1000;
		s = nats_dl.js_PublishMsg(&pa, nats_pool_get_js(), m, &o, &je);
		nats_dl.jsPubAck_Destroy(pa);
	}
	nats_dl.natsMsg_Destroy(m);
	return s;
}

/* map_delete_keys() — delete every key matching filter. */
static int map_delete_keys(nats_cachedb_con *ncon, const char *filter)
{
	struct map_keys keys;
	natsStatus s;
	int i, rc = 0;

	if (map_list(ncon, filter, &keys) < 0)
		return -1;
	for (i = 0; i < keys.count; i++) {
		s = map_delete_key(ncon, keys.keys[i]);
		if (s != NATS_OK && s != NATS_NOT_FOUND) {
			LM_ERR("map: failed to delete '%s': %s\n", keys.keys[i],
				NATS_ERR_TEXT(s));
			rc = -1;
		}
	}
	map_keys_free(&keys);
	return rc;
}

/* map_delete() — delete every field of the map at key. */
static int map_delete(nats_cachedb_con *ncon, const str *key)
{
	char filter[NATS_MAP_KEY_BUF];

	if (map_subject(filter, sizeof(filter), NATS_MAP_NS, key, NULL, 0, 1) < 0) {
		LM_ERR("map: key too long\n");
		return -1;
	}
	return map_delete_keys(ncon, filter);
}

/* map_field_value() — decode a type-tagged field value into pair->val.
 * Returns 0, or -1 if the value is not a map value (skip it). */
static int map_field_value(cdb_pair_t *pair, const char *v, int len)
{
	str s;

	if (len < 1)
		return -1;
	switch (v[0]) {
	case NATS_MAP_VAL_NULL:
		pair->val.type = CDB_NULL;
		return 0;
	case NATS_MAP_VAL_INT32:
		/* 64-bit accumulator: str2sint() overflows on INT_MIN */
		{
			int64_t n = 0;
			int i = 1, neg = 0;

			if (i < len && v[i] == '-') {
				neg = 1;
				i++;
			}
			if (i >= len || len - i > 10)
				return -1;
			for (; i < len; i++) {
				if (v[i] < '0' || v[i] > '9')
					return -1;
				n = n * 10 + (v[i] - '0');
			}
			if (neg)
				n = -n;
			if (n < INT32_MIN || n > INT32_MAX)
				return -1;
			pair->val.val.i32 = (int32_t)n;
		}
		pair->val.type = CDB_INT32;
		return 0;
	case NATS_MAP_VAL_STR:
		s.s = (char *)v + 1;
		s.len = len - 1;
		if (pkg_str_dup(&pair->val.val.st, &s) < 0)
			return -1;
		pair->val.type = CDB_STR;
		return 0;
	}
	return -1;
}

static int map_current_wait = 30;     /* s, for a replica that is behind */
#ifdef UNIT_TESTS
void cn_ut_map_current_wait(int s) { map_current_wait = s; }
#endif
#define MAP_READS 3     /* so often are all maps read at most */
#define MAP_HEARD 5     /* s; a replica not heard for longer answers nobody */
#define MAP_NAMES_WAIT 10       /* s, for one page of the leader's names */
#define MAP_COMPARE 120         /* s, for all comparisons of one restore */

/* the replicas of a bucket's stream, as its leader sees them */
struct map_replicas {
	int behind;     /* heard, but without all that the leader has */
	int unheard;    /* never heard by this leader, which may be a new one */
	int away;       /* offline or not heard for MAP_HEARD; the unheard too */
	char leader[64];
};

/* map_replicas_get() — asks the leader.  Any replica answers a direct get, and
 * one that is behind, as after its server's return, says "not found" for what
 * it lacks.  "Offline" alone does not tell which one is away: the server says
 * so only minutes after a kill, or never.  Returns 0, or -1 without answer. */
static int map_replicas_get(nats_cachedb_con *ncon, struct map_replicas *r)
{
	char stream[160];
	jsStreamInfo *si = NULL;
	jsCtx *js = nats_pool_get_js();
	jsPeerInfo *peer;
	int i;

	memset(r, 0, sizeof *r);
	snprintf(stream, sizeof stream, "KV_%s", ncon->bucket_name);
	if (!js || nats_dl.js_GetStreamInfo(&si, js, stream, NULL, NULL) !=
			NATS_OK || !si)
		return -1;
	if (si->Cluster && si->Cluster->Leader)
		snprintf(r->leader, sizeof r->leader, "%s", si->Cluster->Leader);
	for (i = 0; si->Cluster && i < si->Cluster->ReplicasLen; i++) {
		peer = si->Cluster->Replicas[i];
		if (peer->Offline || peer->Active > MAP_HEARD * 1000000000LL)
			r->away++;
		else if (peer->Current && !peer->Lag)
			continue;
		else if (!peer->Active)
			r->unheard++;
		else
			r->behind++;
	}
	r->away += r->unheard;
	nats_dl.jsStreamInfo_Destroy(si);
	return 0;
}

/* map_replicas_wait() — until no replica that answers is behind, at most
 * map_current_wait: whether something is missing is seen after the reading. */
static void map_replicas_wait(nats_cachedb_con *ncon, struct map_replicas *r)
{
	time_t start = time(NULL);
	int rc, waited;

	for (;;) {
		rc = map_replicas_get(ncon, r);
		waited = time(NULL) - start;
		/* a new leader hears those that live within a second or two */
		if (rc == 0 && !r->behind && (!r->unheard || waited >= MAP_HEARD))
			return;
		if (waited >= map_current_wait)
			break;
		usleep(250000);
	}
	if (rc < 0 || r->behind)
		LM_ERR("map_get: %s of KV_%s for %d s, reading all the same\n",
			rc < 0 ? "no answer from the leader" : "a replica is behind the "
			"leader", ncon->bucket_name, map_current_wait);
}

/* map_info() — the leader's answer about its keys under filter, with their
 * names from offset on: js_GetStreamInfo() cannot ask for them.  *total is
 * their number, delete markers included.  Returns the message or NULL. */
static natsMsg *map_info(nats_cachedb_con *ncon, const char *filter,
		int offset, int *total)
{
	char subject[192], req[NATS_MAP_KEY_BUF + 256], head[256], *p;
	natsConnection *nc = nats_pool_get();
	natsMsg *msg = NULL;
	natsStatus s = NATS_ERR;
	int i, len;

	snprintf(subject, sizeof subject, "$JS.API.STREAM.INFO.KV_%s",
		ncon->bucket_name);
	snprintf(req, sizeof req, "{\"subjects_filter\":\"$KV.%s.%s\","
		"\"offset\":%d}", ncon->bucket_name, filter, offset);
	/* one slow answer is no reason to read everything again */
	for (i = 0; nc && i < MAP_READS; i++) {
		msg = NULL;
		s = nats_dl.natsConnection_RequestString(&msg, nc, subject, req,
			MAP_NAMES_WAIT * 1000);
		if (s != NATS_TIMEOUT)
			break;
	}
	if (s != NATS_OK || !msg) {
		LM_ERR("map_get: the leader of KV_%s does not tell its keys: %s\n",
			ncon->bucket_name, NATS_ERR_TEXT(s));
		return NULL;
	}
	/* {"type":"...","total":N, comes first */
	len = nats_dl.natsMsg_GetDataLength(msg);
	if (len > (int)sizeof head - 1)
		len = sizeof head - 1;
	memcpy(head, nats_dl.natsMsg_GetData(msg), len);
	head[len] = '\0';
	p = strstr(head, "\"total\":");
	if (!p) {
		LM_ERR("map_get: the leader of KV_%s answers: %s\n",
			ncon->bucket_name, head);
		nats_dl.natsMsg_Destroy(msg);
		return NULL;
	}
	*total = atoi(p + strlen("\"total\":"));
	return msg;
}

/* map_last() — what the leader has as the last message of key: 1 a value, 0 a
 * delete marker or nothing, -1 without an answer.  *marker tells the two
 * apart.  A direct get would not do: a replica may lack the key. */
static int map_last(nats_cachedb_con *ncon, const char *key, int *marker)
{
	char stream[160], subject[NATS_MAP_KEY_BUF + 160];
	natsMsg *msg = NULL;
	jsCtx *js = nats_pool_get_js();
	natsStatus s;
	int live;

	*marker = 0;
	snprintf(stream, sizeof stream, "KV_%s", ncon->bucket_name);
	snprintf(subject, sizeof subject, "$KV.%s.%s", ncon->bucket_name, key);
	s = js ? nats_dl.js_GetLastMsg(&msg, js, stream, subject, NULL, NULL) :
		NATS_NOT_YET_CONNECTED;
	if (s == NATS_NOT_FOUND)
		return 0;
	if (s != NATS_OK || !msg) {
		LM_ERR("map_get: the leader of KV_%s does not tell of '%s': %s\n",
			ncon->bucket_name, key, NATS_ERR_TEXT(s));
		return -1;
	}
	live = map_msg_live(msg);
	nats_dl.natsMsg_Destroy(msg);
	*marker = !live;
	return live;
}

/* map_keys_has() — whether the reading saw key, live or deleted */
static int map_keys_has(const struct map_keys *keys, const char *key)
{
	return (keys->count && bsearch(&key, keys->keys, keys->count,
			sizeof(char *), map_keycmp)) ||
		(keys->dead && bsearch(&key, keys->keys + keys->count, keys->dead,
			sizeof(char *), map_keycmp));
}

/* map_keys_add() — for a message only: without memory the key is left out */
static void map_keys_add(struct map_keys *keys, const char *key)
{
	char **k = pkg_realloc(keys->keys, (keys->count + 1) * sizeof *k);

	if (!k)
		return;
	keys->keys = k;
	k[keys->count] = pkg_malloc(strlen(key) + 1);
	if (k[keys->count])
		strcpy(k[keys->count++], key);
}

/* map_lacking() — how many of the leader's live keys under filter the reading
 * lacks, or -1 if the leader does not tell all of them by the deadline.  Names
 * are compared, not numbers: replicas can differ for good in the markers of
 * deleted keys, and a marker too many would hide a live key too few.  The
 * markers that the reading lacks are added to differ. */
static int map_lacking(nats_cachedb_con *ncon, const char *filter,
		const struct map_keys *keys, struct map_keys *differ, time_t deadline)
{
	const str list = str_init("\"subjects\":{");    /* the one of the state */
	str data;
	char name[NATS_MAP_KEY_BUF + 160], prefix[160];
	const char *p, *end, *q;
	natsMsg *msg;
	int plen, len, total, all = -1, offset = 0, got, lack = 0, live, marker;

	plen = snprintf(prefix, sizeof prefix, "$KV.%s.", ncon->bucket_name);
	do {
		msg = map_info(ncon, filter, offset, &total);
		if (!msg)
			return -1;
		p = nats_dl.natsMsg_GetData(msg);
		end = p + nats_dl.natsMsg_GetDataLength(msg);
		data.s = (char *)p;
		data.len = end - p;
		p = str_strstr(&data, &list);
		/* "NAME":N,"NAME":N}; the server gives 100,000 names at a time */
		for (got = 0, p = p ? p + list.len : end;
				p < end && *p == '"'; got++) {
			p++;
			q = memchr(p, '"', end - p);
			if (!q || (len = q - p - plen) <= 0 || len >= (int)sizeof name ||
					memcmp(p, prefix, plen))
				break;
			memcpy(name, p + plen, len);
			name[len] = '\0';
			if (!map_keys_has(keys, name)) {
				live = -1;
				if (time(NULL) >= deadline)
					LM_ERR("map_get: comparing with the leader of KV_%s took "
						"more than %d s\n", ncon->bucket_name, MAP_COMPARE);
				else
					live = map_last(ncon, name, &marker);
				if (live < 0) {
					nats_dl.natsMsg_Destroy(msg);
					return -1;
				}
				lack += live;
				if (marker)
					map_keys_add(differ, name);
			}
			for (p = q; p < end && *p != ',' && *p != '}'; p++);
			if (p < end && *p == ',')
				p++;
		}
		nats_dl.natsMsg_Destroy(msg);
		if (all < 0)
			all = total;
		offset += got;
		/* the pages must be of one and the same list */
		if (total != all || (!got && offset < all)) {
			LM_WARN("map_get: the leader of KV_%s told %d of %d keys, then of "
				"%d\n", ncon->bucket_name, offset, all, total);
			return -1;
		}
	} while (offset < all);
	return lack;
}

/* map_read() — the maps under filter, added to res.  Returns 0 with the keys
 * read, for the caller to free, or -1 with res and keys empty. */
static int map_read(nats_cachedb_con *ncon, const char *filter, cdb_res_t *res,
		struct map_keys *keys)
{
	char mkey[NATS_MAP_KEY_BUF], field[NATS_MAP_KEY_BUF];
	cdb_pair_t *map = NULL, *pair;
	cdb_row_t *row;
	cdb_key_t ck;
	kvEntry *entry;
	const char *cur_enc = NULL;
	natsStatus s;
	int cur_enc_len = 0, ns_len = sizeof(NATS_MAP_NS) - 1;
	int i, n, mlen, flen;

	if (map_list(ncon, filter, keys) < 0)
		return -1;

	for (i = 0; i < keys->count; i++) {
		const char *k = keys->keys[i], *enc_key, *enc_field;
		int enc_key_len;

		/* "_map." enc(key) "." enc(field) */
		if (strncmp(k, NATS_MAP_NS, ns_len) || k[ns_len] != NATS_MAP_SEP)
			continue;
		enc_key = k + ns_len + 1;
		enc_field = strchr(enc_key, NATS_MAP_SEP);
		if (!enc_field || enc_field == enc_key || !enc_field[1])
			continue;
		enc_key_len = enc_field - enc_key;
		enc_field++;

		if (!map || enc_key_len != cur_enc_len ||
				memcmp(enc_key, cur_enc, enc_key_len)) {
			/* a new map: its row */
			mlen = nats_map_decode(enc_key, enc_key_len, mkey, sizeof(mkey));
			if (mlen <= 0) {
				LM_WARN("map_get: undecodable key '%s' skipped\n", k);
				continue;
			}
			row = pkg_malloc(sizeof *row);
			if (!row)
				goto oom;
			INIT_LIST_HEAD(&row->dict);
			ck.name.s = mkey;
			ck.name.len = mlen;
			ck.is_pk = 1;
			map = cdb_mk_pair(&ck, NULL);
			if (!map) {
				pkg_free(row);
				goto oom;
			}
			map->val.type = CDB_DICT;
			INIT_LIST_HEAD(&map->val.val.dict);
			list_add_tail(&map->list, &row->dict);
			list_add_tail(&row->list, &res->rows);
			res->count++;
			cur_enc = enc_key;
			cur_enc_len = enc_key_len;
		}

		flen = nats_map_decode(enc_field, strlen(enc_field), field,
			sizeof(field));
		if (flen <= 0) {
			LM_WARN("map_get: undecodable field in '%s' skipped\n", k);
			continue;
		}
		entry = NULL;
		s = nats_dl.kvStore_Get(&entry, ncon->kv, k);
		if (s == NATS_NOT_FOUND) {
			/* deleted since the listing, or the replica lacks it */
			keys->keys[i][0] = '\0';
			continue;
		}
		if (s != NATS_OK || !entry) {
			/* never a map without some of its fields */
			LM_ERR("map_get: reading '%s' failed: %s\n", k, NATS_ERR_TEXT(s));
			goto error;
		}
		ck.name.s = field;
		ck.name.len = flen;
		ck.is_pk = 0;
		pair = cdb_mk_pair(&ck, NULL);
		if (!pair) {
			nats_dl.kvEntry_Destroy(entry);
			goto oom;
		}
		if (map_field_value(pair, nats_dl.kvEntry_ValueString(entry),
				nats_dl.kvEntry_ValueLen(entry)) < 0) {
			LM_DBG("map_get: '%s' holds no map value, skipped\n", k);
			pkg_free(pair);
		} else {
			list_add_tail(&pair->list, &map->val.val.dict);
		}
		nats_dl.kvEntry_Destroy(entry);
	}
	for (i = n = 0; i < keys->count + keys->dead; i++)
		if (keys->keys[i][0])
			keys->keys[n++] = keys->keys[i];
		else
			pkg_free(keys->keys[i]);
	keys->count = n - keys->dead;

	LM_DBG("map_get: %d map(s)\n", res->count);
	return 0;

oom:
	LM_ERR("no more pkg memory\n");
error:
	map_keys_free(keys);
	cdb_free_rows(res);
	cdb_res_init(res);
	return -1;
}

/**
 * nats_cache_map_get() — the maps at key (key NULL: every map).
 *
 * One row per map, holding a single CDB_DICT pair named after the map key.
 * The keys come sorted from map_list(), so the fields of each map are
 * consecutive.
 *
 * Returns: 0 on success (even if nothing matches), -1 on error.
 */
int nats_cache_map_get(cachedb_con *con, const str *key, cdb_res_t *res)
{
	nats_cachedb_con *ncon;
	char filter[NATS_MAP_KEY_BUF];
	struct map_replicas before, after;
	struct map_keys keys, differ;
	time_t start;
	int i, k, n, lack, marker, changed, spent = 0;

	if (!con || !res) {
		LM_ERR("null parameter\n");
		return -1;
	}
	/* Init the result set BEFORE any failure return: callers may
	 * cdb_free_rows(res) on failure (see the matching fix + rationale
	 * in nats_cache_query, sip_e2e case 040_broker_bounce). */
	cdb_res_init(res);
	ncon = (nats_cachedb_con *)con->data;
	if (!ncon) {
		LM_ERR("null NATS connection\n");
		return -1;
	}
	if (nats_con_refresh_kv(ncon) < 0 || !ncon->kv) {
		LM_DBG("NATS unavailable — operation deferred (fast-fail)\n");
		return -1;
	}
	if (map_subject(filter, sizeof(filter), NATS_MAP_NS, key, NULL, 0, 1) < 0) {
		LM_ERR("map_get: invalid or too long map key\n");
		return -1;
	}
	if (key) {
		if (map_read(ncon, filter, res, &keys) < 0)
			return -1;
		map_keys_free(&keys);
		return 0;
	}

	for (i = 1; ; i++) {
		map_replicas_wait(ncon, &before);
		if (map_read(ncon, filter, res, &keys) < 0)
			return -1;
		memset(&differ, 0, sizeof differ);
		start = time(NULL);
		lack = map_lacking(ncon, filter, &keys, &differ,
			start + MAP_COMPARE - spent);
		map_keys_free(&keys);
		/* a marker does not expire at the same moment everywhere: one that
		 * the leader still has a while later tells that replicas differ */
		if (lack == 0 && differ.count)
			sleep(2);
		for (k = marker = 0; lack == 0 && !marker && k < differ.count &&
				time(NULL) - start < MAP_COMPARE - spent; k++)
			if (map_last(ncon, differ.keys[k], &marker) < 0)
				break;
		n = differ.count;
		map_keys_free(&differ);
		spent += time(NULL) - start;
		/* A replica that came back may have answered before it had all, and a
		 * new leader need not have what the old one had.  A lag now is no
		 * fault: the others had all before the reading. */
		changed = map_replicas_get(ncon, &after) < 0 ? before.away :
			after.away < before.away || (before.leader[0] &&
			strcmp(before.leader, after.leader));
		if (lack == 0 && !changed) {
			if (marker)
				LM_ERR("map_get: the replicas of KV_%s differ in up to %d "
					"deleted keys; nothing is missing. To build them again: 'nats "
					"stream edit KV_%s --replicas 1', then the same with 3\n",
					ncon->bucket_name, n, ncon->bucket_name);
			return 0;
		}
		if (lack < 0)
			LM_WARN("map_get: reading %d of KV_%s: not compared with the "
				"leader's keys\n", i, ncon->bucket_name);
		else
			LM_WARN("map_get: reading %d of KV_%s: %d keys of the leader are "
				"missing%s\n", i, ncon->bucket_name, lack, changed ? ", and a "
				"replica came back or the leader changed" : "");
		cdb_free_rows(res);
		cdb_res_init(res);
		if (i == MAP_READS || spent >= MAP_COMPARE)
			break;
		sleep(1);
	}
	LM_ERR("map_get: KV_%s could not be read whole, %d times. If no NATS server "
		"is away or just back, its replicas differ: 'nats stream edit KV_%s "
		"--replicas 1', then the same with 3, builds them again\n",
		ncon->bucket_name, i, ncon->bucket_name);
	return -1;
}

/**
 * nats_cache_map_set() — set fields of the map at key; with a subkey,
 * also record key as a member of the group subkey.
 *
 * Every value is checked first (string, int32 or null), so an unsupported
 * one fails the call before anything is written.
 *
 * Returns: 0 on success, -1 on error.
 */
int nats_cache_map_set(cachedb_con *con, const str *key, const str *subkey,
                       const cdb_dict_t *pairs)
{
	nats_cachedb_con *ncon;
	char subject[NATS_MAP_KEY_BUF];
	char ibuf[INT2STR_MAX_LEN + 1];
	cdb_pair_t *pair;
	struct list_head *it;
	natsStatus s;
	char *val;
	int len, n;

	if (!con || !key || !pairs || key->len <= 0) {
		LM_ERR("null parameter or empty map key\n");
		return -1;
	}
	list_for_each(it, (struct list_head *)pairs) {
		pair = list_entry(it, cdb_pair_t, list);
		if (pair->key.name.len <= 0) {
			LM_ERR("map_set: empty field name\n");
			return -1;
		}
		if (pair->subkey.len > 0 || pair->ttl) {
			LM_ERR("map_set: field '%.*s' has a %s, which a map field cannot "
				"have here\n", pair->key.name.len, pair->key.name.s,
				pair->ttl ? "TTL" : "subkey");
			return -1;
		}
		if (pair->unset)
			continue;
		if (pair->val.type != CDB_STR && pair->val.type != CDB_INT32 &&
				pair->val.type != CDB_NULL) {
			LM_ERR("map_set: unsupported type %d for field '%.*s'\n",
				pair->val.type, pair->key.name.len,
				pair->key.name.s);   /* not PII: a column name */
			return -1;
		}
	}

	ncon = (nats_cachedb_con *)con->data;
	if (!ncon) {
		LM_ERR("null NATS connection\n");
		return -1;
	}
	/* Fast-fail on a down broker and refresh the KV handle after a
	 * reconnect; otherwise this op blocks the worker during an outage and
	 * can reuse a destroyed handle after reconnect (see nats_con_refresh_kv). */
	if (nats_con_refresh_kv(ncon) < 0 || !ncon->kv) {
		LM_DBG("NATS unavailable — operation deferred (fast-fail)\n");
		return -1;
	}

	list_for_each(it, (struct list_head *)pairs) {
		pair = list_entry(it, cdb_pair_t, list);
		if (map_subject(subject, sizeof(subject), NATS_MAP_NS, key,
				pair->key.name.s, pair->key.name.len, 0) < 0) {
			LM_ERR("map_set: key or field too long\n");
			return -1;
		}
		if (pair->unset) {
			s = map_delete_key(ncon, subject);
			if (s != NATS_OK && s != NATS_NOT_FOUND) {
				LM_ERR("map_set: delete '%s' failed: %s\n", subject,
					NATS_ERR_TEXT(s));
				return -1;
			}
			continue;
		}
		val = ibuf;
		switch (pair->val.type) {
		case CDB_STR:
			len = pair->val.val.st.len + 1;
			val = pkg_malloc(len);
			if (!val) {
				LM_ERR("no more pkg memory\n");
				return -1;
			}
			val[0] = NATS_MAP_VAL_STR;
			if (pair->val.val.st.len)
				memcpy(val + 1, pair->val.val.st.s, pair->val.val.st.len);
			break;
		case CDB_INT32:
			n = snprintf(ibuf + 1, sizeof(ibuf) - 1, "%d", pair->val.val.i32);
			ibuf[0] = NATS_MAP_VAL_INT32;
			len = n + 1;
			break;
		default:   /* CDB_NULL */
			ibuf[0] = NATS_MAP_VAL_NULL;
			len = 1;
			break;
		}
		s = nats_dl.kvStore_Put(NULL, ncon->kv, subject, val, len);
		if (val != ibuf)
			pkg_free(val);
		if (s != NATS_OK) {
			LM_ERR("map_set: put '%s' failed: %s\n", subject,
				NATS_ERR_TEXT(s));
			return -1;
		}
	}

	if (subkey && subkey->len > 0) {
		if (map_subject(subject, sizeof(subject), NATS_MAP_GROUP_NS, subkey,
				key->s, key->len, 0) < 0) {
			LM_ERR("map_set: group or key too long\n");
			return -1;
		}
		s = nats_dl.kvStore_Put(NULL, ncon->kv, subject, "1", 1);
		if (s != NATS_OK) {
			LM_ERR("map_set: group put '%s' failed: %s\n", subject,
				NATS_ERR_TEXT(s));
			return -1;
		}
	}
	return 0;
}

/**
 * nats_cache_map_remove() — delete the map at key, its membership of the
 * group subkey, or (key NULL) every map of the group subkey.  Deleting
 * what does not exist is not an error.
 *
 * Returns: 0 on success, -1 on error.
 */
int nats_cache_map_remove(cachedb_con *con, const str *key,
                          const str *subkey)
{
	nats_cachedb_con *ncon;
	char subject[NATS_MAP_KEY_BUF], member[NATS_MAP_KEY_BUF];
	struct map_keys keys;
	natsStatus s;
	str mkey;
	int i, glen, rc = 0;

	if (subkey && subkey->len <= 0)
		subkey = NULL;
	if (!con || (!key && !subkey) || (key && key->len <= 0)) {
		LM_ERR("null parameter or empty key\n");
		return -1;
	}
	ncon = (nats_cachedb_con *)con->data;
	if (!ncon) {
		LM_ERR("null NATS connection\n");
		return -1;
	}
	/* Fast-fail on a down broker and refresh the KV handle after a
	 * reconnect; otherwise this op blocks the worker during an outage and
	 * can reuse a destroyed handle after reconnect (see nats_con_refresh_kv). */
	if (nats_con_refresh_kv(ncon) < 0 || !ncon->kv) {
		LM_DBG("NATS unavailable — operation deferred (fast-fail)\n");
		return -1;
	}

	if (!subkey)
		return map_delete(ncon, key);

	if (key) {
		/* the map, and its membership of the group */
		if (map_subject(subject, sizeof(subject), NATS_MAP_GROUP_NS, subkey,
				key->s, key->len, 0) < 0) {
			LM_ERR("map_remove: group or key too long\n");
			return -1;
		}
		s = map_delete_key(ncon, subject);
		if (s != NATS_OK && s != NATS_NOT_FOUND) {
			LM_ERR("map_remove: delete '%s' failed: %s\n", subject,
				NATS_ERR_TEXT(s));
			rc = -1;
		}
		return map_delete(ncon, key) < 0 ? -1 : rc;
	}

	/* every map of the group, then the membership entries */
	glen = map_subject(subject, sizeof(subject), NATS_MAP_GROUP_NS, subkey,
		NULL, 0, 1);
	if (glen < 0) {
		LM_ERR("map_remove: group too long\n");
		return -1;
	}
	if (map_list(ncon, subject, &keys) < 0)
		return -1;
	glen -= 1;   /* "_mapgrp.enc(subkey)." -- the members follow */
	for (i = 0; i < keys.count; i++) {
		const char *k = keys.keys[i];

		if ((int)strlen(k) <= glen || strncmp(k, subject, glen))
			continue;
		mkey.len = nats_map_decode(k + glen, strlen(k + glen), member,
			sizeof(member));
		if (mkey.len <= 0) {
			LM_WARN("map_remove: undecodable member '%s' skipped\n", k);
			continue;
		}
		mkey.s = member;
		if (map_delete(ncon, &mkey) < 0)
			rc = -1;
		s = map_delete_key(ncon, k);
		if (s != NATS_OK && s != NATS_NOT_FOUND) {
			LM_ERR("map_remove: delete '%s' failed: %s\n", k,
				NATS_ERR_TEXT(s));
			rc = -1;
		}
	}
	map_keys_free(&keys);
	return rc;
}

