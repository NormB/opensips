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
 * The cachedb_funcs._remove slot: it deletes the row that update() writes for
 * a primary key value (a prefix and an encoded value), while remove() deletes
 * the plain key of that name.  Neither touches the other one.
 */

#include <tap.h>
#include <string.h>
#include <nats/nats.h>

#include "../../../str.h"
#include "../../../cachedb/cachedb.h"
#include "../cachedb_nats.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

cachedb_engine *lookup_cachedb(str *name);

void cn_ut_remove_row(void)
{
	str name = str_init("nats");
	cachedb_engine *cde = lookup_cachedb(&name);
	int (*rm)(cachedb_con *, str *, const str *) = cde ? cde->cdb_func._remove : NULL;
	str aor = str_init("alice@example.com"), col = str_init("aor");
	str empty = { "", 0 }, neg = { NULL, -1 };
	cachedb_con con;
	nats_cachedb_con ncon;

	ok(rm == nats_cache_remove_row, "remove_row: _remove of the \"nats\" engine");

	cn_ut_fake_begin();
	memset(&con, 0, sizeof con);
	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)cn_ut_fake_kv();
	ncon.bucket_name = kv_bucket;
	con.data = &ncon;

	ok(nats_cache_remove_row(&con, &aor, &col) == 0 && !strcmp(cf.seq,
		"delete:json_alice=40example.com,remove:json_alice=40example.com,"),
		"remove_row: the row and its index entries (%s)", cf.seq);
	cf.seq[0] = '\0';
	ok(nats_cache_remove(&con, &col) == 0 && strstr(cf.seq, "delete:aor,"),
		"remove_row: remove() deletes the plain key, not a row (%s)", cf.seq);

	cf.seq[0] = '\0';
	ncon.bucket_name = "another";
	ok(nats_cache_remove_row(&con, &aor, &col) == 0 && !strstr(cf.seq, "remove:"),
		"remove_row: a bucket that is not indexed: the index is left alone");
	ncon.bucket_name = kv_bucket;

	cf.seq[0] = '\0';
	cf.delete_status = NATS_TIMEOUT;
	ok(nats_cache_remove_row(&con, &aor, &col) == -1 && !strstr(cf.seq, "remove:"),
		"remove_row: a failure is an error");
	cf.delete_status = NATS_OK;

	cf.seq[0] = '\0';
	ok(nats_cache_remove_row(NULL, &aor, &col) == -1 &&
		nats_cache_remove_row(&con, NULL, &col) == -1 &&
		nats_cache_remove_row(&con, &empty, &col) == -1 &&
		nats_cache_remove_row(&con, &neg, &col) == -1 && cf.seq[0] == '\0',
		"remove_row: nothing to delete by: an error, no request");
	cn_ut_fake_end();
}
