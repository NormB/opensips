/*
 * Copyright (C) 2026 OpenSIPS Project
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include <tap.h>
#include <stdio.h>
#include <string.h>

#include "../../../str.h"
#include "../../../mem/shm_mem.h"
#include "../dlg.h"
#include "../ua_api.h"
#include "../b2b_entities.h"

/* opensips.cfg sets 16 server and 8 client hash entries */

static str mk_key(char *buf, size_t size, unsigned int hash_index)
{
	str key;

	key.s = buf;
	key.len = snprintf(buf, size, "B2B.%u.1.1.1", hash_index);
	return key;
}

static void test_parse_key(void)
{
	char buf[64];
	str key;
	unsigned int h, l;

	ok(server_hsize == 16 && client_hsize == 8, "table sizes");

	key = mk_key(buf, sizeof buf, 15);
	ok(b2b_parse_key(&key, server_hsize, &h, &l) == 0 && h == 15 && l == 1,
		"last server hash index is accepted");
	key = mk_key(buf, sizeof buf, 16);
	ok(b2b_parse_key(&key, server_hsize, &h, &l) < 0,
		"hash index past the server table is rejected");

	key = mk_key(buf, sizeof buf, 7);
	ok(b2b_parse_key(&key, client_hsize, &h, &l) == 0 && h == 7,
		"last client hash index is accepted");
	key = mk_key(buf, sizeof buf, 8);
	ok(b2b_parse_key(&key, client_hsize, &h, &l) < 0,
		"hash index past the client table is rejected");

	key = mk_key(buf, sizeof buf, 4294967295U);
	ok(b2b_parse_key(&key, server_hsize, &h, &l) < 0,
		"huge hash index is rejected");

	ok(b2b_et_hsize(B2B_SERVER) == 16 && b2b_et_hsize(B2B_CLIENT) == 8 &&
		b2b_et_hsize(B2B_NONE) == 16, "table size by entity type");
}

static void test_lookup_out_of_range(void)
{
	char buf[64];
	str key;

	/* fits the server table, not the client one */
	key = mk_key(buf, sizeof buf, 12);
	ok(b2b_entity_exists(B2B_CLIENT, &key) == 0,
		"client lookup past the client table finds nothing");
	ok(ua_entity_delete(B2B_NONE, &key, 0, 0) < 0,
		"lookup in both tables past the client table finds nothing");

	/* a miss must not leave a table locked */
	key = mk_key(buf, sizeof buf, 3);
	ok(ua_entity_delete(B2B_NONE, &key, 0, 0) < 0 &&
		ua_entity_delete(B2B_NONE, &key, 0, 0) < 0 &&
		b2b_entity_exists(B2B_SERVER, &key) == 0 &&
		b2b_entity_exists(B2B_CLIENT, &key) == 0,
		"a miss in both tables leaves no lock held");

	key = mk_key(buf, sizeof buf, 1000);
	ok(b2b_entity_exists(B2B_SERVER, &key) == 0,
		"server lookup past the server table finds nothing");
	ok(ua_entity_delete(B2B_NONE, &key, 0, 0) < 0,
		"lookup in both tables past both tables finds nothing");
}

/* adds an entity with this key; for a client, the key is also its Call-ID */
static b2b_dlg_t *add_entity(b2b_table table, int et, str *key)
{
	unsigned int h, l;
	b2b_dlg_t *dlg;

	if (b2b_parse_key(key, et == B2B_SERVER ? server_hsize : client_hsize,
			&h, &l) < 0)
		return NULL;
	dlg = shm_malloc(sizeof *dlg);
	if (!dlg)
		return NULL;
	memset(dlg, 0, sizeof *dlg);
	dlg->id = l;
	if (et == B2B_CLIENT)
		dlg->callid = *key;
	if (!b2b_htable_insert(table, dlg, h, key, et, 0, 0, 0))
		return NULL;
	return dlg;
}

static void del_entity(b2b_table table, b2b_dlg_t *dlg, str *key)
{
	unsigned int h, l;

	b2b_parse_key(key, table == server_htable ? server_hsize : client_hsize,
		&h, &l);
	B2BE_LOCK_GET(table, h);
	b2b_delete_record(dlg, table, h);
	B2BE_LOCK_RELEASE(table, h);
}

static void test_lookup_full_key(void)
{
	/* same table position and index, different keys */
	str s1 = str_init("B2B.5.77.1001"), s2 = str_init("B2B.5.77.2002");
	str s3 = str_init("B2B.5.77.3003"), s2leg = str_init("B2B.5.77.2002.1");
	str c1 = str_init("B2B.3.9.5001"), c2 = str_init("B2B.3.9.5002");
	str c3 = str_init("B2B.3.9.5003");
	b2b_dlg_t *d1, *d2, *e1, *e2;

	d1 = add_entity(server_htable, B2B_SERVER, &s1);
	d2 = add_entity(server_htable, B2B_SERVER, &s2);
	e1 = add_entity(client_htable, B2B_CLIENT, &c1);
	e2 = add_entity(client_htable, B2B_CLIENT, &c2);
	if (!ok(d1 && d2 && e1 && e2, "entities sharing an index are added"))
		return;

	ok(b2b_search_htable(server_htable, 5, 77, &s1) == d1 &&
		b2b_search_htable(server_htable, 5, 77, &s2) == d2,
		"each server key finds its own entity");
	ok(b2b_search_htable(server_htable, 5, 77, &s2leg) == d2,
		"a server key with a leg index finds its entity");
	ok(b2b_search_htable(client_htable, 3, 9, &c1) == e1 &&
		b2b_search_htable(client_htable, 3, 9, &c2) == e2,
		"each client key finds its own entity");
	ok(b2b_entity_exists(B2B_SERVER, &s3) == 0 &&
		b2b_entity_exists(B2B_CLIENT, &c3) == 0,
		"a key matching only the index finds nothing");

	del_entity(server_htable, d1, &s1);
	del_entity(server_htable, d2, &s2);
	del_entity(client_htable, e1, &c1);
	del_entity(client_htable, e2, &c2);
}

void mod_tests(void)
{
	test_parse_key();
	test_lookup_out_of_range();
	test_lookup_full_key();
}
