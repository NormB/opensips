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
#include <string.h>

#include "../../../str.h"
#include "../../../cachedb/cachedb.h"
#include "../records.h"
#include "../b2b_logic.h"
#include "../b2bl_db.h"

static int set_calls, set_refuse_from, set_refuse_to;

static int fake_map_set(cachedb_con *con, const str *key, const str *subkey,
		const cdb_dict_t *pairs)
{
	set_calls++;
	return set_calls >= set_refuse_from && set_calls <= set_refuse_to ? -1 : 0;
}

/* one dump, the writes from..to refused: how many are tried */
static int dump(int from, int to)
{
	set_calls = 0;
	set_refuse_from = from;
	set_refuse_to = to;
	b2b_logic_dump(0);
	return set_calls;
}

static void test_dump_refused(void)
{
	static b2bl_tuple_t t[5];
	static b2bl_entity_id_t e[2];
	str key = str_init("1.1"), scenario = str_init("s");
	int i;

	for (i = 0; i < 5; i++) {
		t[i].key = &key;
		t[i].scenario_id = &scenario;
		t[i].bridge_entities[0] = &e[0];
		t[i].bridge_entities[1] = &e[1];
		t[i].db_flag = i == 2 ? INSERTDB_FLAG : UPDATEDB_FLAG;
		t[i].next = i < 4 ? &t[i + 1] : NULL;
	}
	b2bl_db_init();
	cdb_url = str_init("fake:");
	b2bl_cdbf.map_set = fake_map_set;
	b2bl_htable[0].first = &t[0];

	ok(dump(2, 3) == 5 && t[0].db_flag == NO_UPDATEDB_FLAG &&
		t[1].db_flag == UPDATEDB_FLAG && t[2].db_flag == INSERTDB_FLAG &&
		t[3].db_flag == NO_UPDATEDB_FLAG && t[4].db_flag == NO_UPDATEDB_FLAG,
		"a refused write keeps its flag and does not stop the others");
	ok(dump(0, 0) == 2 && dump(0, 0) == 0,
		"the next dump writes only what was refused, and once");

	for (i = 0; i < 5; i++)
		t[i].db_flag = UPDATEDB_FLAG;
	ok(dump(1, 5) == 3 && dump(0, 0) == 5,
		"three refused in a row end the dump, the next one writes all");

	set_calls = 0;
	set_refuse_from = set_refuse_to = 1;
	b2bl_db_update(&t[0]);
	ok(t[0].db_flag == UPDATEDB_FLAG && dump(0, 0) == 1,
		"an update refused outside a dump is written by the next dump");

	b2bl_htable[0].first = NULL;
	memset(&b2bl_cdbf, 0, sizeof b2bl_cdbf);
	memset(&cdb_url, 0, sizeof cdb_url);
}

void mod_tests(void)
{
	test_dump_refused();
}
