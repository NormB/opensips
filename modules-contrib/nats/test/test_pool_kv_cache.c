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
 * The KV handles of the shared pool: one per bucket, bound once and
 * handed out again from a per-process cache of 16; the handles are the
 * pool's to destroy, so a bucket that does not fit the cache is refused
 * instead of handed out uncached (the callers never destroy a handle:
 * each call would bind and leak another one).  After a reconnect the
 * cached handles are destroyed and bound again.
 *
 * The real pool (nats_pool.c) against the fake libnats of nats_ut_fake.c.
 */

#include <tap.h>
#include <stdio.h>
#include <string.h>

#include "../../../globals.h"   /* ready_time */
#include "../nats_pool.h"

#include "nats_ut.h"
#include "nats_ut_fake.h"

static int open_js(void)
{
	return nats_pool_register("nats://127.0.0.1:4222", "test", 2000, 3) == 0
		&& nats_pool_get_js() != NULL;
}

static kvStore *bucket(int i)
{
	char name[32];

	snprintf(name, sizeof name, "bucket_%d", i);
	return nats_pool_get_kv(name, 1, 1, 0);
}

static int s_bound_once(void)
{
	kvStore *a, *b;

	if (!open_js())
		return 0;
	a = nats_pool_get_kv("users", 1, 1, 0);
	b = nats_pool_get_kv("users", 1, 1, 0);
	return a != NULL && a == b && nf.n_kv_bind == 1 && nf.n_kv_create == 0;
}

static int s_missing_bucket_created(void)
{
	nf.kv_bind_status = NATS_NOT_FOUND;
	return open_js() && nats_pool_get_kv("users", 3, 5, 60) != NULL
		&& nf.n_kv_create == 1
		/* and cached like a bound one */
		&& nats_pool_get_kv("users", 3, 5, 60) != NULL
		&& nf.n_kv_create == 1;
}

static int s_expiry_marker(void)
{
	/* the server raises an expiry to that of the marker when the bucket
	 * keeps a history */
	nf.kv_bind_status = NATS_NOT_FOUND;
	return open_js() && nats_pool_get_kv("one", 1, 1, 0) != NULL
		&& nf.marker_ttl == 60000000000LL
		&& nats_pool_get_kv("many", 1, 5, 0) != NULL
		&& nf.marker_ttl == 1000000000LL;
}

static int s_old_server(void)
{
	/* nats-server before 2.11: a bucket without expiry, and a warning */
	nf.kv_bind_status = NATS_NOT_FOUND;
	nf.no_marker_ttl = 1;
	return open_js() && nats_pool_get_kv("one", 1, 1, 0) != NULL
		&& nf.n_kv_create == 1 && nf.marker_ttl == 0
		&& strstr(nats_ut_log(), "nats kv edit one --marker-ttl 30s") != NULL
		&& nats_pool_get_kv("many", 1, 5, 0) != NULL
		&& strstr(nats_ut_log(), "nats kv edit many --marker-ttl 1s") != NULL;
}

static int s_bucket_info(void)
{
	struct nats_bucket_info info;

	if (nats_pool_bucket_info("users", &info) != -1)
		return 0;               /* no connection */
	nf.stream.MaxAge = 5;
	nf.stream.MaxMsgsPerSubject = 64;
	nf.stream.Replicas = 3;
	return open_js() && nats_pool_bucket_info("users", &info) == 0
		&& info.maxage_ns == 5 && info.history == 64 && info.replicas == 3;
}

static int s_no_answer_not_created(void)
{
	nf.kv_bind_status = NATS_TIMEOUT;
	if (!open_js() || nats_pool_get_kv("users", 3, 5, 60) != NULL
	    || nf.n_kv_create != 0)
		return 0;
	/* and bound as soon as the servers answer */
	nf.kv_bind_status = NATS_OK;
	return nats_pool_get_kv("users", 3, 5, 60) != NULL
		&& nf.n_kv_create == 0;
}

#define NO_LEADER "JetStream system temporarily unavailable"

/* get "users" as a process does that has not started up yet */
static kvStore *get_at_start(void)
{
	time_t ready = ready_time;
	kvStore *kv;

	ready_time = 0;
	kv = nats_pool_get_kv("users", 3, 1, 0);
	ready_time = ready;
	return kv;
}

static int s_start_waits_for_leader(void)
{
	nf.kv_bind_status = NATS_TIMEOUT;
	nf.kv_bind_fails = 2;
	nf.kv_bind_takes_ms = 1000;
	return open_js() && get_at_start() != NULL && nf.n_kv_ask == 3
		&& nf.n_kv_create == 0
		&& strstr(nats_ut_log(), "has no leader yet") != NULL
		&& strstr(nats_ut_log(), "cannot be bound") == NULL;
}

static int s_start_waits_after_refusal(void)
{
	nf.kv_bind_status = NATS_ERR;
	nf.lib_error = NO_LEADER;
	nf.kv_bind_fails = 1;
	return open_js() && get_at_start() != NULL && nf.n_kv_ask == 2
		&& nf.slept_ms >= 100;          /* no busy loop */
}

static int s_start_wait_ends(void)
{
	/* 5 s, for all buckets together */
	nf.kv_bind_status = NATS_TIMEOUT;
	nf.kv_bind_takes_ms = 1000;
	if (!open_js() || get_at_start() != NULL || nf.n_kv_ask != 5
	    || strstr(nats_ut_log(), "cannot be bound") == NULL)
		return 0;
	return get_at_start() == NULL && nf.n_kv_ask == 6;
}

static int s_start_other_errors_at_once(void)
{
	nf.kv_bind_status = NATS_ERR;
	nf.lib_error = "permissions violation";
	if (!open_js() || get_at_start() != NULL || nf.n_kv_ask != 1)
		return 0;
	nf.kv_bind_status = NATS_INVALID_ARG;
	return get_at_start() == NULL && nf.n_kv_ask == 2 && nf.slept_ms == 0;
}

static int s_running_does_not_wait(void)
{
	nf.kv_bind_status = NATS_TIMEOUT;
	nf.kv_bind_fails = 1;
	return open_js() && nats_pool_get_kv("users", 3, 1, 0) == NULL
		&& nf.n_kv_ask == 1 && nf.slept_ms == 0;
}

static int s_no_leader_not_an_old_server(void)
{
	/* the bucket would be created without expiry, for good */
	nf.kv_bind_status = NATS_NOT_FOUND;
	nf.kv_create_status = NATS_ERR;
	nf.lib_error = NO_LEADER;
	return open_js() && get_at_start() != NULL && nf.n_kv_create == 1
		&& nf.marker_ttl != 0
		&& strstr(nats_ut_log(), "cannot expire") == NULL;
}

static int s_cache_full_refused_not_leaked(void)
{
	int i;

	if (!open_js())
		return 0;
	for (i = 0; i < NATS_POOL_MAX_KV_BUCKETS; i++)
		if (!bucket(i))
			return 0;
	if (nf.n_kv_bind != NATS_POOL_MAX_KV_BUCKETS || nf.n_kv_destroy != 0)
		return 0;
	/* the 17th: bound, then destroyed and refused -- every time */
	for (i = 1; i <= 3; i++)
		if (bucket(100) != NULL
		    || nf.n_kv_bind != NATS_POOL_MAX_KV_BUCKETS + i
		    || nf.n_kv_destroy != i)
			return 0;
	/* the cached ones are still handed out, without a bind */
	return bucket(0) != NULL && bucket(NATS_POOL_MAX_KV_BUCKETS - 1) != NULL
		&& nf.n_kv_bind == NATS_POOL_MAX_KV_BUCKETS + 3
		&& strstr(nats_ut_log(), "KV bucket cache full") != NULL;
}

static int s_reconnect_rebinds(void)
{
	if (!open_js() || !bucket(1) || !bucket(2) || nf.n_kv_bind != 2)
		return 0;
	nf.reconnected_cb(nats_pool_get(), NULL);
	/* the old handles are destroyed, not dropped */
	return bucket(1) != NULL && nf.n_kv_destroy == 2 && nf.n_kv_bind == 3
		&& bucket(1) != NULL && nf.n_kv_bind == 3;
}

static int s_disconnect_rebinds(void)
{
	if (!open_js() || !bucket(1))
		return 0;
	nf.disconnected_cb(nats_pool_get(), NULL);
	return bucket(1) != NULL && nf.n_kv_destroy == 1 && nf.n_kv_bind == 2;
}

static int s_bad_names(void)
{
	char longest[128], too_long[129];

	memset(longest, 'b', sizeof longest - 1);
	longest[sizeof longest - 1] = '\0';
	memset(too_long, 'b', sizeof too_long - 1);
	too_long[sizeof too_long - 1] = '\0';
	/* a name cut to fit the cache key would collide with another one */
	return open_js()
		&& nats_pool_get_kv(NULL, 1, 1, 0) == NULL
		&& nats_pool_get_kv("", 1, 1, 0) == NULL
		&& nats_pool_get_kv(too_long, 1, 1, 0) == NULL
		&& nf.n_kv_bind == 0
		&& nats_pool_get_kv(longest, 1, 1, 0) != NULL;
}

static int s_no_connection_no_handle(void)
{
	/* not registered: no JetStream context, no bind */
	return nats_pool_get_kv("users", 1, 1, 0) == NULL && nf.n_kv_bind == 0;
}

static int s_reconnect_log_without_url(void)
{
	/* libnats could not tell the URL and left the buffer alone: the
	 * line ends after "to", nothing of the stack is logged */
	char raw[512];
	size_t n;

	if (!open_js())
		return 0;
	nats_ut_log_clear();
	nf.connurl_status = NATS_CONNECTION_CLOSED;
	nf.reconnected_cb(nats_pool_get(), NULL);
	n = nats_ut_log_raw(raw, sizeof raw);
	return n == strlen("NATS pool: reconnected to \n")
		&& memcmp(raw, "NATS pool: reconnected to \n", n) == 0;
}

static int s_reconnect_log_redacted(void)
{
	if (!open_js())
		return 0;
	nats_ut_log_clear();
	nf.connurl = "nats://bob:s3cr3t@n1.example.test:4222";
	nf.reconnected_cb(nats_pool_get(), NULL);
	return strstr(nats_ut_log(), "[redacted]@n1.example.test:4222") != NULL
		&& strstr(nats_ut_log(), "s3cr3t") == NULL;
}

void nats_ut_pool_kv_cache(void)
{
	nats_ut_run("a bucket is bound once and then served from the cache",
		s_bound_once);
	nats_ut_run("a bucket that does not exist is created, then cached",
		s_missing_bucket_created);
	nats_ut_run("a created bucket does not lengthen the expiry of a key",
		s_expiry_marker);
	nats_ut_run("a server without key expiry: the bucket is created, a warning",
		s_old_server);
	nats_ut_run("the configuration of a bucket is the server's",
		s_bucket_info);
	nats_ut_run("a bucket is not created because the bind got no answer",
		s_no_answer_not_created);
	nats_ut_run("start: a bucket without a leader is asked for again",
		s_start_waits_for_leader);
	nats_ut_run("... after a refusal at once too, with a pause",
		s_start_waits_after_refusal);
	nats_ut_run("... for 5 s, all buckets together", s_start_wait_ends);
	nats_ut_run("... and not after any other error",
		s_start_other_errors_at_once);
	nats_ut_run("a running process does not wait for a leader",
		s_running_does_not_wait);
	nats_ut_run("a bucket created without a leader keeps its expiry",
		s_no_leader_not_an_old_server);
	nats_ut_run("17th bucket: its handle is destroyed and the call refused",
		s_cache_full_refused_not_leaked);
	nats_ut_run("after a reconnect the handles are destroyed and bound again",
		s_reconnect_rebinds);
	nats_ut_run("after a disconnect too", s_disconnect_rebinds);
	nats_ut_run("NULL, empty and over-long bucket names are refused",
		s_bad_names);
	nats_ut_run("no handle without a registered pool", s_no_connection_no_handle);
	nats_ut_run("reconnect log line when libnats gives no URL",
		s_reconnect_log_without_url);
	nats_ut_run("reconnect log line: credentials of the URL redacted",
		s_reconnect_log_redacted);
}
