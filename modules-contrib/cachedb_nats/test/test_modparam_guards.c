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
 * mod_init validation of the operator parameters: a bad value refuses
 * startup (fail loudly at boot, never misbehave silently at runtime).
 *
 *   cdbn_linger_guard(linger)   0 ok / -1 refuse.  Range 0..86400: negative
 *                               is meaningless; > 1 day is almost certainly a
 *                               typo'd epoch pasted into the config.
 *   cdbn_reap_interval_guard()  0 ok / -1 refuse: the reaper is the only
 *                               expiry mechanism, so it cannot be off.
 *
 * Replaces tests/test_modparam_guards.c on the real guards; its
 * _marker_ttl_guard half modelled kv_marker_ttl, which production no
 * longer has (RETIRED, approved model half).
 */

#include <tap.h>
#include <limits.h>
#include <string.h>

#include "../cachedb_nats_expiry.h"
#include "../cachedb_nats_watch.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

int cn_ut_check_params(void);
void cn_ut_check_index_params(void);
extern int nats_cas_retries, nats_map_marker_ttl, index_resync_interval_secs;
extern int cdbn_fts_on;

/* does mod_init's check refuse @v for the parameter? */
static int refused(int *param, int v)
{
	int saved = *param, rc;

	*param = v;
	rc = cn_ut_check_params();
	*param = saved;
	return rc == -1;
}

static int index_log(int fts, int watches, int secs, const char *text)
{
	int saved_secs = index_resync_interval_secs, saved_n = kv_watch_count;

	cn_ut_fake_log_clear();
	cdbn_fts_on = fts;
	kv_watch_count = watches;
	index_resync_interval_secs = secs;
	cn_ut_check_index_params();
	index_resync_interval_secs = saved_secs;
	kv_watch_count = saved_n;
	return strstr(cn_ut_fake_log(), text) != NULL;
}

#define CHECK(cond, msg) ok((cond), "modparam_guards: %s", (msg))

void cn_ut_modparam_guards(void)
{
	diag("nats_expired_linger range 0..86400:");
	CHECK(cdbn_linger_guard(0) == 0, "0 (default, reclaim ASAP) => ok");
	CHECK(cdbn_linger_guard(30) == 0, "30 => ok");
	CHECK(cdbn_linger_guard(86400) == 0, "86400 (1 day, the ceiling) => ok");
	CHECK(cdbn_linger_guard(-1) == -1, "-1 => refused");
	CHECK(cdbn_linger_guard(86401) == -1, "86401 => refused (typo'd epoch)");
	CHECK(cdbn_linger_guard(INT_MIN) == -1, "INT_MIN => refused");
	CHECK(cdbn_linger_guard(INT_MAX) == -1, "INT_MAX => refused");

	diag("the reaper cannot be turned off:");
	CHECK(cdbn_reap_interval_guard(30) == 0, "reaper on => ok");
	CHECK(cdbn_reap_interval_guard(1) == 0, "1 s => ok");
	CHECK(cdbn_reap_interval_guard(0) == -1, "reaper off => refused");
	CHECK(cdbn_reap_interval_guard(-1) == -1, "negative interval => refused");
	CHECK(cdbn_reap_interval_guard(INT_MIN) == -1, "INT_MIN => refused");

	diag("values that would be replaced silently:");
	CHECK(cn_ut_check_params() == 0, "this configuration => ok");
	CHECK(refused(&nats_cas_retries, 0), "cas_retries 0 => refused");
	CHECK(!refused(&nats_cas_retries, 1), "cas_retries 1 => ok");
	CHECK(refused(&nats_map_marker_ttl, -1), "map_marker_ttl -1 => refused");
	CHECK(refused(&index_resync_interval_secs, -1),
		"index_resync_interval_secs -1 => refused");

	diag("kv_watch patterns that can match a key:");
	CHECK(cdbn_watch_pattern_ok(">") && cdbn_watch_pattern_ok("*") &&
		cdbn_watch_pattern_ok("a.*.b") && cdbn_watch_pattern_ok("a.>") &&
		cdbn_watch_pattern_ok("json_x"), "whole-token wildcards => ok");
	CHECK(!cdbn_watch_pattern_ok("json_>") && !cdbn_watch_pattern_ok("foo*") &&
		!cdbn_watch_pattern_ok("*a.b") && !cdbn_watch_pattern_ok("a.>.b"),
		"wildcards inside a token, '>' not last => refused");
	CHECK(!cdbn_watch_pattern_ok("a..b") && !cdbn_watch_pattern_ok(".a") &&
		!cdbn_watch_pattern_ok("a."), "an empty token => refused");

	diag("search index settings without effect:");
	cn_ut_fake_begin();
	CHECK(index_log(0, 0, 60, "cachedb_nats_fts is not loaded"),
		"a resync interval without the module => warning");
	CHECK(index_log(1, 0, 0, "no kv_watch pattern"),
		"the module without watch and interval => warning");
	CHECK(!index_log(1, 1, 0, "no kv_watch pattern") &&
		!index_log(1, 0, 60, "no kv_watch pattern"),
		"with either => no warning");
	cn_ut_fake_end();
}
