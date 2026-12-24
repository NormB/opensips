/*
 * Copyright (C) 2026 OpenSIPS Solutions
 * Copyright (C) 2026 Norm Brandinger <n.brandinger@gmail.com>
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
 *
 * The expiry of cache_store(), cache_add() and cache_sub(): it reaches the
 * server with the value, a bucket that takes none refuses the call and stores
 * nothing, and a counter changed without an expiry keeps the one it has.
 */

#include <tap.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <nats/nats.h>

#include "../../../cachedb/cachedb.h"
#include "../cachedb_nats.h"
#include "../cachedb_nats_native.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

static nats_cachedb_con ncon;
static cachedb_con con;
static str key = str_init("k1");

static void start(int takes_ttl)
{
	cn_ut_fake_begin();
	memset(&con, 0, sizeof con);
	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)cn_ut_fake_kv();
	ncon.bucket_name = "b";
	con.data = &ncon;
	cf.have_stream_last = 1;
	cf.allow_msg_ttl = takes_ttl;
}

/* the stored counter: its value and revision, its Nats-TTL header (NULL: none)
 * and its age */
static void stored(const char *val, uint64_t rev, const char *ttl, int age)
{
	snprintf(cf.val_buf, sizeof cf.val_buf, "%s", val);
	cf.get.status = NATS_OK;
	cf.get.val = cf.val_buf;
	cf.get.val_len = (int)strlen(cf.val_buf);
	cf.get.rev = rev;
	cf.last_seq = rev;
	cf.last_ttl = ttl;
	cf.last_time = ((int64_t)time(NULL) - age) * 1000000000LL;
}

static int wrote(void)
{
	return strstr(cf.seq, "publish:") || strstr(cf.seq, "put:") ||
		strstr(cf.seq, "create:") || strstr(cf.seq, "update_string") ||
		strstr(cf.seq, "create_string");
}

static int set(int expires)
{
	str val = str_init("v");

	cf.seq[0] = '\0';
	return nats_cache_set(&con, &key, &val, expires);
}

static int add(int expires, int *nv)
{
	cf.seq[0] = '\0';
	cf.publish_ttl = cf.create_ttl = -1;
	*nv = 0;
	return nats_cache_add(&con, &key, 1, expires, nv);
}

static void store(void)
{
	start(1);
	ok(set(30) == 0 && cf.publish_ttl == 30000 && !strcmp(cf.published, "v"),
		"key_expiry: the expiry goes to the server with the value (%lld ms)",
		(long long)cf.publish_ttl);
	ok(strstr(cf.seq, "msg:$KV.b.k1,") && strstr(cf.seq, "header:Nats-Rollup=sub,")
		&& strstr(cf.seq, "publish:0,"),
		"key_expiry: written over any revision, the older ones are dropped");
	ok(set(30) == 0 && !strstr(cf.seq, "stream_info"),
		"key_expiry: the bucket is asked once");
	ok(set(0) == 0 && strstr(cf.seq, "put:k1,") && !strstr(cf.seq, "publish"),
		"key_expiry: without an expiry a plain put");
	ok(set(-5) == -1 && !wrote(), "key_expiry: a negative expiry stores nothing");
	cf.publish_status = NATS_ERR;
	cf.publish_jerr = 10166;
	ok(set(30) == -1, "key_expiry: a refusal of the server reaches the script");
	cn_ut_fake_end();

	start(0);
	ok(set(30) == -1 && !wrote(),
		"key_expiry: a bucket without allow_msg_ttl: an error, nothing stored");
	ok(strstr(cn_ut_fake_log(), "nats kv edit b --marker-ttl 1s") != NULL,
		"key_expiry: ... and the log says how to switch it on, 1 s for a "
		"history over 1");
	ok(set(0) == 0 && strstr(cf.seq, "put:k1,"),
		"key_expiry: ... which stores what has no expiry");
	cf.allow_msg_ttl = 1;
	ok(set(30) == 0 && cf.publish_ttl == 30000,
		"key_expiry: ... and takes one as soon as it is switched on");
	cn_ut_fake_end();

	start(0);
	cf.max_per_key = 1;
	ok(set(30) == -1 &&
		strstr(cn_ut_fake_log(), "nats kv edit b --marker-ttl 30s") != NULL,
		"key_expiry: ... 30 s for a history of 1");
	cn_ut_fake_end();

	/* with a history of 1 there is nothing to roll up */
	start(1);
	cf.max_per_key = 1;
	cf.marker_ttl = 30000000000LL;
	ok(set(2) == 0 && cf.publish_ttl == 2000 && !strstr(cf.seq, "Nats-Rollup"),
		"key_expiry: a history of 1: no rollup");
	ok(!strstr(cn_ut_fake_log(), "makes an expiry of"),
		"key_expiry: ... and the server takes a short expiry as it is");
	cn_ut_fake_end();

	start(1);
	cf.max_per_key = 5;
	cf.marker_ttl = 30000000000LL;
	ok(set(60) == 0 && !strstr(cn_ut_fake_log(), "makes an expiry of"),
		"key_expiry: a history of 5: an expiry over the markers' TTL");
	ok(set(2) == 0 &&
		strstr(cn_ut_fake_log(), "makes an expiry of 2 s last 30 s") != NULL,
		"key_expiry: ... a shorter one lasts longer than asked: a warning");
	cn_ut_fake_log_clear();
	ok(set(2) == 0 && !strstr(cn_ut_fake_log(), "makes an expiry of"),
		"key_expiry: ... once");
	cn_ut_fake_end();

	start(1);
	cf.have_stream_last = 0;
	ok(set(30) == -1 && !wrote(),
		"key_expiry: a bucket that does not answer: an error, nothing stored");
	cn_ut_fake_end();
}

static void counter(void)
{
	int nv, rc;

	start(1);
	rc = add(20, &nv);
	ok(rc == 0 && nv == 1 && cf.create_ttl == 20000,
		"key_expiry: a new counter expires (%lld ms)", (long long)cf.create_ttl);
	stored("4", 7, "20s", 5);
	rc = add(20, &nv);
	ok(rc == 0 && nv == 5 && cf.publish_ttl == 20000 && strstr(cf.seq, "publish:7,"),
		"key_expiry: an expiry starts anew with each change, at the revision read");
	rc = add(0, &nv);
	ok(rc == 0 && nv == 5 && cf.publish_ttl >= 14000 && cf.publish_ttl <= 15000,
		"key_expiry: without one the counter keeps the time it has left (%lld ms)",
		(long long)cf.publish_ttl);
	rc = set(0);
	ok(rc == 0 && strstr(cf.seq, "put:k1,") && !strstr(cf.seq, "last_msg"),
		"key_expiry: a store without one makes the key permanent");
	rc = nats_cache_sub(&con, &key, 1, 20, &nv);
	ok(rc == 0 && nv == 3 && cf.publish_ttl == 20000, "key_expiry: cache_sub() too");

	stored("4", 7, "1h1m1.5s", 0);
	rc = add(0, &nv);
	ok(rc == 0 && cf.publish_ttl >= 3661000 && cf.publish_ttl <= 3662000,
		"key_expiry: a duration in hours and minutes (%lld ms)",
		(long long)cf.publish_ttl);
	stored("4", 7, "20", 60);
	rc = add(0, &nv);
	ok(rc == 0 && cf.publish_ttl == 1000,
		"key_expiry: plain seconds; past its time: the shortest, not for ever");
	stored("4", 7, "20s", -600);
	rc = add(0, &nv);
	ok(rc == 0 && cf.publish_ttl == 20000,
		"key_expiry: a clock that is behind does not lengthen it");
	stored("4", 7, "soon", 0);
	rc = add(0, &nv);
	ok(rc == -1 && !wrote(), "key_expiry: an expiry not understood: refused");
	stored("4", 7, "never", 0);
	rc = add(0, &nv);
	ok(rc == 0 && strstr(cf.seq, "update_string"), "key_expiry: 'never' is none");
	stored("4", 7, NULL, 0);
	rc = add(0, &nv);
	ok(rc == 0 && strstr(cf.seq, "update_string"),
		"key_expiry: a counter without an expiry gets none");
	cf.last_seq = 8;
	rc = add(0, &nv);
	ok(rc == -1 && !wrote(),
		"key_expiry: changed since it was read: read again, never written blind");
	cf.last_seq = 7;
	ok(add(-1, &nv) == -1 && !wrote(), "key_expiry: a negative expiry is refused");
	cf.publish_status = NATS_ERR;
	cf.publish_jerr = 10166;
	rc = add(20, &nv);
	ok(rc == -1 && !strstr(strstr(cf.seq, "publish:") + 1, "publish:"),
		"key_expiry: the server's refusal is no conflict: not tried again");
	cn_ut_fake_end();

	start(0);
	stored("4", 7, NULL, 0);
	rc = add(20, &nv);
	ok(rc == -1 && !wrote(), "key_expiry: a bucket that takes none: not changed");
	rc = add(0, &nv);
	ok(rc == 0 && nv == 5 && strstr(cf.seq, "update_string"),
		"key_expiry: ... and counts without an expiry as before");
	rc = add(0, &nv);
	ok(rc == 0 && !strstr(cf.seq, "stream_info") && !strstr(cf.seq, "last_msg"),
		"key_expiry: ... without a further request");
	cn_ut_fake_end();
}

/* nats_kv_update() on a bucket of its own: the function remembers the answer
 * of a bucket for the life of the process */
static void update(void)
{
	str b = str_init("expiring"), val = str_init("v");
	int rev = 7;

	start(1);
	stored("x", 7, "20s", 5);
	cf.seq[0] = '\0';
	ok(w_nats_kv_update(NULL, &b, &key, &val, &rev) == 1 &&
		strstr(cf.seq, "publish:7,") && cf.publish_ttl >= 14000 &&
		cf.publish_ttl <= 15000,
		"key_expiry: nats_kv_update() keeps the time left (%lld ms)",
		(long long)cf.publish_ttl);
	cf.publish_status = NATS_ERR;
	cf.publish_jerr = 10071;
	ok(w_nats_kv_update(NULL, &b, &key, &val, &rev) == -2,
		"key_expiry: ... changed between the two requests: -2");
	cf.publish_jerr = 10164;
	ok(w_nats_kv_update(NULL, &b, &key, &val, &rev) == -2,
		"key_expiry: ... and with the code of a cluster");
	cf.publish_jerr = 10077;
	ok(w_nats_kv_update(NULL, &b, &key, &val, &rev) == -1,
		"key_expiry: ... another refusal: -1");
	cf.publish_status = NATS_OK;
	cf.last_seq = 8;
	cf.seq[0] = '\0';
	ok(w_nats_kv_update(NULL, &b, &key, &val, &rev) == -2 && !wrote(),
		"key_expiry: ... another revision: -2, nothing written");
	cf.last_seq = 7;
	cf.last_ttl = NULL;
	cf.publish_ttl = -1;
	ok(w_nats_kv_update(NULL, &b, &key, &val, &rev) == 1 && cf.publish_ttl == 0,
		"key_expiry: ... a key without an expiry gets none");
	cn_ut_fake_end();
}

void cn_ut_key_expiry(void)
{
	store();
	counter();
	update();
}
