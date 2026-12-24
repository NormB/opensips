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
 * Strict security for usrloc deployments: the default stays warn-only,
 * but require_secure_url=1 refuses to start on an insecure connection URL
 * (plaintext nats:// and/or no credentials) and
 * require_usrloc_safe_bucket=1 refuses a bound bucket with a non-zero
 * backing-stream MaxAge (it silently expires permanent contacts).  On
 * mod_init's real steps through UNIT_TESTS wrappers (cn_ut_init_pool,
 * cn_ut_bucket_checks in cachedb_nats.c) with fake pool registration and
 * bucket info; the URL is set through the module's own nats_url modparam
 * entry (the cachedb_url list is freed by child_init before the tests run,
 * see the observation in DISPOSITION.md).
 * Replaces tests/test_strict_security.c (its verdict model and greps).
 */

#include <tap.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "../../nats/nats_bind.h"
#include "../../../sr_module.h"
#include "../../../mi/mi.h"
#include "../../../lib/cJSON.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

int cn_ut_init_pool(void);
int cn_ut_bucket_checks(void);
int cn_ut_add_url_bucket(const char *name);
void cn_ut_forget_settings(void);
extern int kv_replicas, kv_history;
extern int require_secure_url, require_usrloc_safe_bucket;

static int n_reg;
static int64_t maxage;

static int f_register(const char *url, const char *mod, int rw, int mr)
{ (void)url; (void)mod; (void)rw; (void)mr; n_reg++; return 0; }
static void f_bind_tls(const char *m) { (void)m; }
static int f_auth(void) { return 0; }
static int no_info, n_replicas, n_history;
static char asked[128];                  /* the buckets asked for */
static int f_info(const char *bucket, struct nats_bucket_info *i)
{
	snprintf(asked + strlen(asked), sizeof asked - strlen(asked), "%s,", bucket);
	i->maxage_ns = maxage;
	i->history = n_history;
	i->replicas = n_replicas;
	return no_info ? -1 : 0;
}

/* the module's own setter of an integer modparam */
static int set_int_param(const char *name, long v)
{
	struct sr_module *m;
	const param_export_t *p;

	for (m = modules; m; m = m->next)
		if (m->exports && !strcmp(m->exports->name, "cachedb_nats"))
			for (p = m->exports->params; p && p->name; p++)
				if (!strcmp(p->name, name) && (p->type & USE_FUNC_PARAM))
					return ((param_func_t)p->param_pointer)(
						INT_PARAM, (void *)v);
	return -2;
}

/* the number @name of the MI command nats_kv_status, -1 without it */
static int mi_status(const char *name)
{
	struct sr_module *m;
	const mi_export_t *c = NULL;
	mi_response_t *resp;
	cJSON *item;
	int v = -1;

	for (m = modules; m; m = m->next)
		if (m->exports && !strcmp(m->exports->name, "cachedb_nats"))
			for (c = m->exports->mi_cmds; strcmp(c->name, "nats_kv_status"); )
				c++;
	resp = c ? c->recipes[0].cmd(NULL, NULL) : NULL;
	if (!resp)
		return -2;
	item = cJSON_GetObjectItem(cJSON_GetObjectItem(resp, "result"), name);
	if (item)
		v = item->valueint;
	free_mi_response(resp);
	return v;
}

static char **nats_url_param(void)
{
	struct sr_module *m;
	const param_export_t *p;

	for (m = modules; m; m = m->next)
		if (m->exports && !strcmp(m->exports->name, "cachedb_nats"))
			for (p = m->exports->params; p && p->name; p++)
				if (!strcmp(p->name, "nats_url"))
					return (char **)p->param_pointer;
	return NULL;
}

static int pool(int strict, const char *url)
{
	char **nu = nats_url_param(), *saved = nu ? *nu : NULL;
	int saved_strict = require_secure_url, rc;

	if (nu)
		*nu = (char *)url;
	require_secure_url = strict;
	n_reg = 0;
	cn_ut_fake_log_clear();
	rc = cn_ut_init_pool();
	require_secure_url = saved_strict;
	if (nu)
		*nu = saved;
	return rc;
}

static int bucket(int strict, int64_t ns)
{
	int saved = require_usrloc_safe_bucket, rc;

	require_usrloc_safe_bucket = strict;
	maxage = ns;
	cn_ut_fake_log_clear();
	rc = cn_ut_bucket_checks();
	require_usrloc_safe_bucket = saved;
	return rc;
}

void cn_ut_strict_security(void)
{
	cn_ut_fake_begin();
	nats_api.pool_register = f_register;
	nats_api.pool_register_default = f_register;
	nats_api.pool_bind_tls = f_bind_tls;
	nats_api.pool_auth_configured = f_auth;
	nats_api.pool_bucket_info = f_info;

	ok(nats_url_param() != NULL, "strict_security: nats_url modparam found");
	ok(pool(0, "nats://127.0.0.1:14222") == 0 && n_reg == 1 && strstr(cn_ut_fake_log(), "INSECURE"),
		"strict_security: insecure URL warns and starts by default");
	ok(pool(1, "nats://127.0.0.1:14222") == -1 && n_reg == 0 && strstr(cn_ut_fake_log(), "refusing to start"),
		"strict_security: insecure URL refused under require_secure_url=1");
	ok(pool(1, "tls://user:pass@nats.example.com:4222") == 0 && n_reg == 1 &&
		!strstr(cn_ut_fake_log(), "INSECURE"),
		"strict_security: tls:// with credentials starts under strict");
	ok(pool(1, "tls://nats.example.com:4222") == -1 && n_reg == 0,
		"strict_security: tls:// without credentials refused under strict");
	ok(pool(1, "nats://user:pass@nats.example.com:4222") == -1,
		"strict_security: plaintext with credentials refused under strict");

	/* after child_init freed the cachedb_url list, init_pool must not
	 * read it again: it falls back to the default URL */
	ok(pool(0, NULL) == 0 && n_reg == 1 && strstr(cn_ut_fake_log(), "no nats_url or cachedb_url"),
		"strict_security: no nats_url after child_init: the freed cachedb_url list is not read");

	ok(bucket(1, 0) == 0, "strict_security: MaxAge=0 bucket proceeds (strict)");
	ok(bucket(0, 3600000000000LL) == 0 && strstr(cn_ut_fake_log(), "SILENTLY EXPIRE"),
		"strict_security: MaxAge!=0 warns by default");
	ok(bucket(1, 3600000000000LL) == -1 && strstr(cn_ut_fake_log(), "refusing to start"),
		"strict_security: MaxAge!=0 refused under require_usrloc_safe_bucket=1");
	ok(bucket(1, 1) == -1, "strict_security: even 1 ns MaxAge refused under strict");
	no_info = 1;
	ok(bucket(0, 0) == 0 && bucket(1, 0) == -1,
		"strict_security: a bucket that cannot be read is refused under strict only");
	no_info = 0;

	diag("MI nats_kv_status shows the bucket, not the script:");
	n_replicas = 1;
	n_history = 7;
	maxage = 60000000000LL;
	ok(mi_status("replicas") == 1 && mi_status("history") == 7 &&
		mi_status("ttl") == 60, "kv_status: the values of the server");
	no_info = 1;
	ok(mi_status("replicas") == -1, "kv_status: none while it cannot be asked");
	no_info = 0;

	diag("a bucket that differs from the script:");
	{
		int saved_r = kv_replicas, saved_h = kv_history;

		n_replicas = 1;
		n_history = 64;
		cn_ut_forget_settings();
		ok(bucket(0, 0) == 0 && !strstr(cn_ut_fake_log(), "exists with"),
			"bucket_checks: nothing set, nothing compared");
		ok(set_int_param("kv_replicas", 0) == -1 &&
			set_int_param("kv_history", 0) == -1 &&
			set_int_param("kv_history", 65) == -1,
			"bucket_checks: kv_replicas and kv_history out of range: refused");
		ok(set_int_param("kv_replicas", 3) == 0 &&
			set_int_param("kv_history", 64) == 0 && bucket(0, 0) == 0 &&
			strstr(cn_ut_fake_log(), "exists with 1 replicas") &&
			!strstr(cn_ut_fake_log(), "64 history"),
			"bucket_checks: the setting that differs is reported");
		asked[0] = '\0';
		ok(cn_ut_add_url_bucket("claims") == 0 &&
			cn_ut_add_url_bucket("claims") == 0 &&
			cn_ut_add_url_bucket("unit_tests") == 0 &&
			bucket(0, 3600000000000LL) == 0 &&
			!strcmp(asked, "unit_tests,claims,") &&
			!strstr(cn_ut_fake_log(), "'claims' has a non-zero"),
			"bucket_checks: the bucket of a cachedb_url is checked, its age accepted");
		cn_ut_forget_settings();
		kv_replicas = saved_r;
		kv_history = saved_h;
	}
	cn_ut_fake_end();
}
