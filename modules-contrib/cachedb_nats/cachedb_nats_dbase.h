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
 * cachedb_nats_dbase.h — KV Store Parameters and Buffer Constants
 *
 * Module:  cachedb_nats
 *
 * Declares the module-level KV bucket configuration parameters (set via
 * opensips.cfg modparam) and buffer size / retry constants used by the
 * cachedb_nats_dbase.c implementation.
 *
 * Key constants:
 *   NATS_KEY_BUF_SIZE   — maximum key buffer for null-termination
 *   NATS_VAL_BUF_SIZE   — maximum value buffer for null-termination
 *   NATS_CAS_RETRIES    — legacy/unused; the operative CAS retry limit is
 *                         the nats_cas_retries modparam (default 10)
 *
 * Key externs:
 *   kv_bucket, kv_replicas, kv_history, kv_ttl — bucket parameters
 */

#ifndef CACHEDB_NATS_DBASE_H
#define CACHEDB_NATS_DBASE_H

#include <string.h>

#include "cachedb_nats.h"

/*
 * Module parameters for KV bucket configuration.
 * Defined in cachedb_nats.c, set via modparam in opensips.cfg.
 * These values are used when creating a new KV bucket (existing
 * buckets retain their server-side configuration).
 */

/* KV bucket name.  Default: "opensips".
 * Must be a valid NATS subject token (no dots, colons, or spaces). */
extern char *kv_bucket;

/* JetStream replication factor for the KV bucket.
 * Default: 3 (matches the 3-node cluster).  Minimum: 1. */
extern int   kv_replicas;

/* Number of historical revisions to retain per key.
 * Default: 1 (current value only).  Raise only for nats_kv_history()
 * consumers. */
extern int   kv_history;

/* Bucket-wide TTL in seconds.  Default: 0 (no expiration).
 * When set, all keys in the bucket expire after this duration
 * unless updated. */
extern int   kv_ttl;

/* map_marker_ttl modparam: life, in seconds, of the marker of a removed map
 * field.  0 (default): for ever. */
extern int   nats_map_marker_ttl;

/* Whether the search index serves this connection: it holds the documents of
 * kv_bucket only, and its entries do not name a bucket. */
static inline int nats_con_indexed(const nats_cachedb_con *ncon)
{
	return cdbn_fts_on && !strcmp(ncon->bucket_name, kv_bucket);
}

/* Maximum buffer size in bytes for null-terminating KV keys.
 * OpenSIPS str values are not null-terminated; the dbase layer
 * copies keys into a stack buffer of this size before passing
 * to nats.c (which requires C strings). */
#define NATS_KEY_BUF_SIZE   512

/* Maximum buffer size in bytes for null-terminating KV values.
 * Same rationale as NATS_KEY_BUF_SIZE.  Values exceeding this
 * size are heap-allocated instead. */
#define NATS_VAL_BUF_SIZE   4096

/* Legacy/unused default CAS retry count.  The operative retry limit for
 * atomic counter operations (nats_cache_add, nats_cache_sub) is the
 * nats_cas_retries modparam (default 10), read at runtime; this macro is
 * retained only for historical reference.  Each retry reads the current
 * value, computes the new value, and attempts a CAS update.  If all retries
 * fail (due to concurrent writers), the operation returns -1. */
#define NATS_CAS_RETRIES    3

/**
 * Reject keys NATS KV cannot represent as a subject token: control
 * chars, whitespace, wildcards ('*'/'>') and the ':' map separator
 * (the rules live in the shared modules-contrib/nats validator).  Shared by
 * the scalar dbase ops and the native/map/raw paths
 * (cachedb_nats_native.c).
 *
 * @param s  the key (OpenSIPS str; NULL / empty rejected).
 * @return 0 if the key is valid, -1 otherwise (logs an LM_ERR that
 *         includes the key).
 *
 * Pure check on caller memory: no allocation, no locking.  Context:
 * SIP workers, at the top of every cachedb/native KV op.
 */
int validate_kv_key(const str *s);

/* Limit, in ms, for a whole listing of keys.  It is many messages and not one
 * request, so kv_op_timeout_ms does not fit; libnats has no limit of its own. */
#define NATS_KV_LIST_TIMEOUT_MS   30000

/* The expiry of a single key (cachedb_nats_dbase.c).  Of @ncon they use the
 * bucket name and the remembered answer only. */

/**
 * Whether the bucket takes an expiry per key (allow_msg_ttl).
 *
 * @param must  the caller cannot do without: a "no" is asked again at once
 *              and logged as an error.
 * @return 1 yes, 0 no, -1 without an answer (logged).
 */
int nats_con_key_ttl(nats_cachedb_con *ncon, int must);

/* what an error proposes for `nats kv edit --marker-ttl`: no expiry can be
 * shorter where a key has more than one message */
#define NATS_MARKER_TTL(ncon)   ((ncon)->one_msg ? "30s" : "1s")

/**
 * Log, once per connection, that the server will keep a key longer than the
 * @ttl seconds asked (after nats_con_key_ttl()).
 */
void nats_key_ttl_check_min(nats_cachedb_con *ncon, int64_t ttl);

/**
 * The seconds that the value of @key at revision @rev has left, at least 1;
 * 0 if it does not expire.  Its age is taken with this host's clock.
 *
 * @return 0, 1 if the key has another revision by now, -1 on error (logged).
 */
int nats_key_ttl_left(nats_cachedb_con *ncon, const char *key, uint64_t rev,
	int64_t *left);

/**
 * Write a value that the server removes after @ttl seconds; with @last, only
 * over that revision.  Older revisions of the key are dropped.  @je is the
 * server's error code: 10071 for another revision than @last.
 */
natsStatus nats_put_expiring(nats_cachedb_con *ncon, const char *key,
	const char *data, int len, int64_t ttl, uint64_t last, uint64_t *rev,
	jsErrCode *je);

/**
 * Should a failed KV compare-and-swap write be retried?  Only an actual
 * conflict (revision mismatch / key already exists) is retryable; a
 * timeout or connection error is transient/fatal and just wastes the
 * retry budget (re-attempting it on a degraded broker can stall a SIP
 * worker for the whole budget, ~100 s).
 *
 * @param s  the natsStatus from the failed CAS write.
 * @return 1 to retry (NATS_ERR / NATS_MISMATCH etc. — a CAS conflict),
 *         0 to bail (timeout / connection down).
 *
 * Pure classification: no allocation, no locking; any process context.
 */
static inline int nats_cas_should_retry(natsStatus s)
{
	switch (s) {
	case NATS_TIMEOUT:
	case NATS_CONNECTION_CLOSED:
	case NATS_CONNECTION_DISCONNECTED:
		return 0;
	default:
		return 1;   /* NATS_ERR / NATS_MISMATCH etc. -- a CAS conflict */
	}
}

#endif /* CACHEDB_NATS_DBASE_H */
