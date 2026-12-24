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
 * An index hit whose KV row is gone (another node deleted it after this
 * node indexed it) must not be skipped silently: the query evicts the
 * stale index entry and counts index_miss_kv, and returns the rows that
 * do exist.  The index query path of nats_cache_query on fakes (index
 * binds on, cn_ut_fake.h).  Replaces tests/test_index_stale_recovery.c
 * (source greps).
 */

#include <tap.h>
#include <string.h>
#include <nats/nats.h>

#include "../../../mem/mem.h"
#include "../../../cachedb/cachedb.h"
#include "../cachedb_nats.h"
#include "../cachedb_nats_json.h"
#include "../cachedb_nats_stats.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

static cachedb_con con;
static nats_cachedb_con ncon;

static void fake_con(void)
{
	memset(&con, 0, sizeof con);
	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)cn_ut_fake_kv();
	ncon.bucket_name = kv_bucket;
	con.data = &ncon;
}

static unsigned long misses(void)
{
	nats_cdb_stats_t *s = nats_cdb_stats_slot();

	return s ? atomic_load(&s->index_miss_kv) : 0;
}

/* update() of the document that a field selects through the index */
static void update_by_field(cdb_filter_t *f)
{
	cdb_dict_t pairs;
	cdb_filter_t f2;
	int rc;

	INIT_LIST_HEAD(&pairs);
	cdb_dict_add_int32(&pairs, "x", 1, 5);
	cf.resolve_key = "json_a";
	cf.get.val = "{\"domain\":\"example.com\"}";
	cf.get.val_len = (int)strlen(cf.get.val);
	cf.get.rev = 3;

	cf.seq[0] = '\0';
	cf.resolve_rc = 1;
	rc = nats_cache_update(&con, f, &pairs);
	ok(rc == 0 && strstr(cf.seq, "get:json_a,") && strstr(cf.seq, "publish:3,"),
		"index_stale_recovery: one match is updated (rc %d, %s)", rc, cf.seq);

	cf.seq[0] = '\0';
	cf.resolve_rc = 2;
	ok(nats_cache_update(&con, f, &pairs) == -1 && !strstr(cf.seq, "publish") &&
		strstr(cn_ut_fake_log(), "more than one document"),
		"index_stale_recovery: two matches: refused, not the first one updated");
	cf.resolve_rc = 0;
	cf.get.status = NATS_NOT_FOUND;
	ok(nats_cache_update(&con, f, &pairs) == -1 && !strstr(cf.seq, "create"),
		"index_stale_recovery: no match: refused, no document 'json_example.com'");
	cf.resolve_rc = 1;
	ok(nats_cache_update(&con, f, &pairs) == -1 && !strstr(cf.seq, "create") &&
		strstr(cf.seq, "remove:json_a,"),
		"index_stale_recovery: deleted meanwhile: refused, not created anew");
	cf.get.status = NATS_OK;
	cf.get.val = "{\"domain\":\"other.com\"}";
	cf.get.val_len = (int)strlen(cf.get.val);
	ok(nats_cache_update(&con, f, &pairs) == -1 && !strstr(cf.seq, "publish"),
		"index_stale_recovery: a document that does not match any more is left");

	f2 = *f;
	f->next = &f2;
	cf.seq[0] = '\0';
	ok(nats_cache_update(&con, f, &pairs) == -1 && cf.seq[0] == '\0',
		"index_stale_recovery: a second filter is refused, not dropped");
	f->next = NULL;
	f->key.is_pk = 1;
	f->op = CDB_OP_LT;
	ok(nats_cache_update(&con, f, &pairs) == -1 && cf.seq[0] == '\0',
		"index_stale_recovery: 'less than' on the primary key is refused");
	f->op = CDB_OP_EQ;
	list_entry(pairs.next, cdb_pair_t, list)->ttl = 30;
	ok(nats_cache_update(&con, f, &pairs) == -1 && cf.seq[0] == '\0',
		"index_stale_recovery: a TTL of a single field is refused");
	f->key.is_pk = 0;
	cdb_free_entries(&pairs, NULL);
}

void cn_ut_index_stale_recovery(void)
{
	cdb_filter_t f;
	cdb_res_t res;
	unsigned long m0;
	int rc;

	cn_ut_fake_begin();
	fake_con();
	memset(&f, 0, sizeof f);
	f.key.name.s = "domain";
	f.key.name.len = 6;
	f.op = CDB_OP_EQ;
	f.val.is_str = 1;
	f.val.s.s = "example.com";
	f.val.s.len = 11;
	cf.match[0] = "json_gone";
	cf.n_match = 1;
	cf.get.status = NATS_NOT_FOUND;          /* deleted by another node */
	m0 = misses();
	rc = nats_cache_query(&con, &f, &res);
	ok(rc == 0 && res.count == 0, "index_stale_recovery: a stale hit returns no row (rc %d)", rc);
	ok(strstr(cf.seq, "query,get:json_gone,remove:json_gone,") != NULL,
		"index_stale_recovery: ... the stale entry is evicted from the index (%s)", cf.seq);
	ok(misses() == m0 + 1, "index_stale_recovery: ... and index_miss_kv counts it");
	ok(cf.n_release == 1, "index_stale_recovery: the matched key set is released");
	cdb_free_rows(&res);

	cf.seq[0] = '\0';
	cf.get.status = NATS_OK;                 /* the row is there */
	cf.get.val = "{\"aor\":\"alice\",\"contacts\":{\"c1\":{\"expires\":0}}}";
	cf.get.val_len = (int)strlen(cf.get.val);
	rc = nats_cache_query(&con, &f, &res);
	ok(rc == 0 && res.count == 1 && strstr(cf.seq, "remove") == NULL && misses() == m0 + 1,
		"index_stale_recovery: a live hit is returned, nothing evicted (rows %d)", res.count);
	cdb_free_rows(&res);

	update_by_field(&f);

	/* the index holds the documents of kv_bucket only, and no long values */
	cf.seq[0] = '\0';
	cf.n_next = cf.i_next = 0;
	ncon.bucket_name = "another";
	rc = nats_cache_query(&con, &f, &res);
	ok(!strstr(cf.seq, "query,") && strstr(cf.seq, "watch"),
		"index_stale_recovery: another bucket is scanned, its rows are not in the index");
	if (rc == 0)
		cdb_free_rows(&res);
	ncon.bucket_name = kv_bucket;
	cf.seq[0] = '\0';
	{
		static char big[1100];

		memset(big, 'v', sizeof big);
		f.val.s.s = big;
		f.val.s.len = sizeof big;
	}
	rc = nats_cache_query(&con, &f, &res);
	ok(!strstr(cf.seq, "query,") && strstr(cf.seq, "watch"),
		"index_stale_recovery: a value too long for the index: a scan");
	if (rc == 0)
		cdb_free_rows(&res);
	cn_ut_fake_end();
}
