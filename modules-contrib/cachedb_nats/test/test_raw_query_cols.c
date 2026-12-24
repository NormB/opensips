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
 * A raw "KV KEYS" query builds a cdb_raw_entry reply that the cachedb
 * core frees with free_raw_fetch(reply, expected_kv_no, rows): each row
 * must therefore have max(expected_kv_no, 1) columns, the extra ones
 * zeroed (they free as NULL).  One column per row made the core free read
 * past every row.  The real nats_cache_raw_query_impl on fakes, freed by
 * the real core free_raw_fetch, with the pkg balance checked through the
 * allocator (PKG_GET_USED).  Replaces tests/test_raw_query_cols.c (its
 * column model, the core-free model and greps).
 */

#include <tap.h>
#include <string.h>
#include <nats/nats.h>

#include "../../nats/nats_bind.h"
#include "../../../mem/mem.h"
#include "../../../cachedb/cachedb.h"
#include "../cachedb_nats.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

static char *keys[] = { "json_alice", "json_bob" };

static natsStatus f_keys(kvKeysList *l, kvStore *kv, const kvWatchOptions *o)
{
	(void)kv;
	cf.list_timeout = o ? o->Timeout : 0;
	l->Keys = keys;
	l->Count = 2;
	return NATS_OK;
}
static void f_keys_destroy(kvKeysList *l) { (void)l; }
static natsStatus f_purge(kvStore *kv, const char *key, const kvPurgeOptions *o)
{ (void)kv; (void)key; (void)o; return NATS_OK; }

/* KV BUCKET INFO: the numbers of a bucket of 3 GB */
static natsStatus f_status(kvStatus **st, kvStore *kv)
{ (void)kv; *st = (kvStatus *)0x5002; return NATS_OK; }
static void f_status_destroy(kvStatus *st) { (void)st; }
static const char *f_st_bucket(const kvStatus *st) { (void)st; return "b"; }
static uint64_t f_st_values(const kvStatus *st) { (void)st; return 7; }
static int64_t f_st_history(const kvStatus *st) { (void)st; return 5; }
static int64_t f_st_ttl(const kvStatus *st) { (void)st; return 60000000000LL; }
static int64_t f_st_replicas(const kvStatus *st) { (void)st; return 3; }
static uint64_t f_st_bytes(const kvStatus *st) { (void)st; return 3000000000ULL; }

/* the return code of a raw query; its reply is freed */
static int raw(const char *cmd)
{
	cachedb_con con;
	nats_cachedb_con ncon;
	str attr = { (char *)cmd, (int)strlen(cmd) };
	cdb_raw_entry **reply = NULL;
	int n = 0, rc;

	memset(&con, 0, sizeof con);
	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)cn_ut_fake_kv();
	con.data = &ncon;
	rc = nats_cache_raw_query_impl(&con, &attr, &reply, 1, &n);
	if (rc == 0 && reply)
		free_raw_fetch(reply, 1, n);
	return rc;
}

static void bucket_info(void)
{
	cachedb_con con;
	nats_cachedb_con ncon;
	str attr = str_init("KV BUCKET INFO");
	cdb_raw_entry **reply = NULL, *r;
	unsigned long u0 = PKG_GET_USED();
	int n = 0, rc;

	memset(&con, 0, sizeof con);
	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)cn_ut_fake_kv();
	con.data = &ncon;
	rc = nats_cache_raw_query_impl(&con, &attr, &reply, 8, &n);
	r = rc == 0 && reply ? reply[0] : NULL;
	ok(r && r[1].type == CDB_INT32 && r[1].val.n == 7 && r[3].val.n == 60 &&
		r[4].val.n == 3, "raw_query_cols: BUCKET INFO: the numbers");
	ok(r && r[5].type == CDB_STR && r[5].val.s.len == 10 &&
		!memcmp(r[5].val.s.s, "3000000000", 10),
		"raw_query_cols: BUCKET INFO: a number over 32 bits is a string");
	ok(r && r[6].type == CDB_NULL && r[7].type == CDB_NULL,
		"raw_query_cols: BUCKET INFO: a column too many is null, not 0");
	if (r)
		free_raw_fetch(reply, 8, n);
	ok(PKG_GET_USED() == u0, "raw_query_cols: BUCKET INFO: freed balanced");
}

/* rows of a KV KEYS reply asked for @cols columns; *zeroed: the extra
 * columns are all null; the reply is freed as the core frees it */
static int keys_reply(int cols, int *zeroed, int *names_ok, long *pkg_delta)
{
	cachedb_con con;
	nats_cachedb_con ncon;
	str attr = str_init("KV KEYS");
	cdb_raw_entry **reply = NULL;
	int n = -1, i, j, rc, ncols = cols >= 1 ? cols : 1;
	unsigned long u0 = PKG_GET_USED();

	memset(&con, 0, sizeof con);
	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)cn_ut_fake_kv();
	con.data = &ncon;
	rc = nats_cache_raw_query_impl(&con, &attr, &reply, cols, &n);
	*zeroed = 1;
	*names_ok = 1;
	for (i = 0; rc == 0 && reply && i < n; i++) {
		if (reply[i][0].type != CDB_STR || reply[i][0].val.s.len != (int)strlen(keys[i]) ||
				memcmp(reply[i][0].val.s.s, keys[i], reply[i][0].val.s.len))
			*names_ok = 0;
		for (j = 1; j < ncols; j++)
			if (reply[i][j].type != CDB_NULL || reply[i][j].val.s.s != NULL)
				*zeroed = 0;
	}
	if (rc == 0 && reply)
		free_raw_fetch(reply, ncols, n);
	*pkg_delta = (long)(PKG_GET_USED() - u0);
	return rc == 0 ? n : -1;
}

void cn_ut_raw_query_cols(void)
{
	int n, z, names;
	long d;

	cn_ut_fake_begin();
	nats_dl.kvStore_Keys = f_keys;
	nats_dl.kvKeysList_Destroy = f_keys_destroy;
	nats_dl.kvStore_Purge = f_purge;
	nats_dl.kvStore_Status = f_status;
	nats_dl.kvStatus_Destroy = f_status_destroy;
	nats_dl.kvStatus_Bucket = f_st_bucket;
	nats_dl.kvStatus_Values = f_st_values;
	nats_dl.kvStatus_History = f_st_history;
	nats_dl.kvStatus_TTL = f_st_ttl;
	nats_dl.kvStatus_Replicas = f_st_replicas;
	nats_dl.kvStatus_Bytes = f_st_bytes;

	n = keys_reply(1, &z, &names, &d);
	ok(n == 2 && names && d == 0, "raw_query_cols: 1 column: both keys, freed balanced (rows %d, pkg %ld)", n, d);
	n = keys_reply(3, &z, &names, &d);
	ok(n == 2 && names, "raw_query_cols: 3 columns: both keys in column 0");
	ok(z, "raw_query_cols: 3 columns: the extra columns are null, not 0");
	ok(cf.list_timeout > 0, "raw_query_cols: the listing has a limit (%lld ms)",
		(long long)cf.list_timeout);
	ok(d == 0, "raw_query_cols: 3 columns: the core frees it in bounds and balanced (pkg %ld)", d);
	n = keys_reply(0, &z, &names, &d);
	ok(n == 2 && d == 0, "raw_query_cols: expected_kv_no 0 clamps to 1 column");
	n = keys_reply(-5, &z, &names, &d);
	ok(n == 2 && d == 0, "raw_query_cols: a negative expected_kv_no clamps to 1 column");

	ok(raw("KV KEYS") == 0 && raw("kv keys") == 0, "raw_query_cols: KV KEYS");
	ok(raw("KV KEYS json_*") == -1,
		"raw_query_cols: KV KEYS takes no pattern: refused, not all keys");
	ok(raw("KV PURGE a b") == -1 && raw("KV BUCKET INFO other") == -1,
		"raw_query_cols: a word too many is refused");
	bucket_info();
	cn_ut_fake_end();
}
