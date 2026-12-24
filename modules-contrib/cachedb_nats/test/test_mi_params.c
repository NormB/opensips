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
 * The parameters of the MI functions: one of a wrong type is an error and not
 * read as absent, the reply names the page limit in force, and domains that
 * are left out of a summary are counted in every format.
 */

#include <tap.h>
#include <string.h>
#include <nats/nats.h>

#include "../../nats/nats_bind.h"
#include "../../../mi/mi.h"
#include "../../../lib/cJSON.h"
#include "../cachedb_nats_reg.h"
#include "../cachedb_nats_kvobs.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

static cJSON *args;

static void arg(const char *name, cJSON *val)
{
	if (!args)
		args = cJSON_CreateObject();
	cJSON_AddItemToObject(args, name, val);
}

static mi_response_t *call(mi_cmd_f *cmd)
{
	mi_params_t params;
	mi_response_t *resp;

	params.item = args;
	params.list = NULL;
	resp = cmd(&params, NULL);
	if (args)
		cJSON_Delete(args);
	args = NULL;
	return resp;
}

/* the code of an error reply, 0 for a result, -1 for no reply */
static int code(mi_response_t *resp)
{
	cJSON *err, *c;
	int rc = 0;

	if (!resp)
		return -1;
	err = cJSON_GetObjectItem(resp, "error");
	if (err) {
		c = cJSON_GetObjectItem(err, "code");
		rc = c ? c->valueint : -2;
	}
	free_mi_response(resp);
	return rc;
}

/* a number in the result, -1 without it */
static int number(mi_response_t *resp, const char *name)
{
	cJSON *item = resp ? cJSON_GetObjectItem(resp, "result") : NULL;
	int n;

	item = item ? cJSON_GetObjectItem(item, name) : NULL;
	n = item ? item->valueint : -1;
	if (resp)
		free_mi_response(resp);
	return n;
}

/* the bucket holds one row, whose domain is too long for the summary */
static void one_row(void)
{
	static char doc[400];

	if (!doc[0]) {
		strcpy(doc, "{\"aor\":\"a@");
		memset(doc + strlen(doc), 'd', 250);
		strcat(doc, "\",\"contacts\":{\"c\":{\"expires\":0}}}");
	}
	memset(cf.next, 0, sizeof cf.next);
	cf.next[0].status = NATS_OK;
	cf.next[0].key = "json_a";
	cf.next[0].op = kvOp_Put;
	cf.next[0].val = doc;
	cf.next[0].val_len = (int)strlen(doc);
	cf.next[1].status = NATS_OK;
	cf.n_next = 2;
	cf.i_next = 0;
}

static natsStatus f_js_kv(kvStore **kv, jsCtx *js, const char *bucket)
{
	(void)js; (void)bucket;
	*kv = (kvStore *)cn_ut_fake_kv();
	return NATS_OK;
}
static void f_kv_destroy(kvStore *kv) { (void)kv; }
static natsStatus f_keys(kvKeysList *l, kvStore *kv, const kvWatchOptions *o)
{
	static char *keys[] = { "k1", "k2" };

	(void)kv;
	cf.list_timeout = o ? o->Timeout : 0;
	l->Keys = keys;
	l->Count = 2;
	return NATS_OK;
}
static void f_keys_destroy(kvKeysList *l) { (void)l; }
static natsStatus f_streams(jsStreamInfoList **l, jsCtx *js, jsOptions *o,
		jsErrCode *je)
{
	static jsStreamInfoList none;

	(void)js; (void)o; (void)je;
	*l = &none;
	return NATS_OK;
}
static void f_streams_destroy(jsStreamInfoList *l) { (void)l; }

void cn_ut_mi_params(void)
{
	cn_ut_fake_begin();
	nats_dl.js_KeyValue = f_js_kv;
	nats_dl.kvStore_Destroy = f_kv_destroy;
	nats_dl.kvStore_Keys = f_keys;
	nats_dl.kvKeysList_Destroy = f_keys_destroy;
	nats_dl.js_Streams = f_streams;
	nats_dl.jsStreamInfoList_Destroy = f_streams_destroy;

	one_row();
	arg("filter", cJSON_CreateArray());
	ok(code(call(mi_nats_reg_list)) == JSONRPC_INVAL_PARAMS_CODE,
		"mi_params: nats_reg_list: a filter that is an array is an error");
	arg("filter", cJSON_CreateObject());
	ok(code(call(mi_nats_stream_list)) == JSONRPC_INVAL_PARAMS_CODE,
		"mi_params: nats_stream_list: ... an object too");
	arg("filter", cJSON_CreateArray());
	ok(code(call(mi_nats_kv_keys)) == JSONRPC_INVAL_PARAMS_CODE,
		"mi_params: nats_kv_keys: ... and there");
	one_row();
	arg("domains", cJSON_CreateString("yes"));
	ok(code(call(mi_nats_reg_summary)) == JSONRPC_INVAL_PARAMS_CODE,
		"mi_params: nats_reg_summary: domains=yes is an error, not 0");
	one_row();
	arg("domains", cJSON_CreateNumber(1));
	arg("format", cJSON_CreateArray());
	ok(code(call(mi_nats_reg_summary)) == 400,
		"mi_params: nats_reg_summary: a format that is an array is an error");
	ok(cf.seq[0] == '\0', "mi_params: ... before any request (%s)", cf.seq);

	one_row();
	ok(code(call(mi_nats_reg_summary)) == 0, "mi_params: absent parameters are fine");
	one_row();
	arg("filter", cJSON_CreateString("limit=5000"));
	ok(number(call(mi_nats_reg_list), "limit") == 200,
		"mi_params: nats_reg_list: the reply has the limit in force");
	arg("filter", cJSON_CreateString("limit=5000"));
	ok(number(call(mi_nats_kv_keys), "limit") == 200,
		"mi_params: nats_kv_keys: the same");
	ok(cf.list_timeout > 0, "mi_params: nats_kv_keys: the listing has a limit");
	arg("filter", cJSON_CreateString("limit=5000"));
	ok(number(call(mi_nats_stream_list), "limit") == 200,
		"mi_params: nats_stream_list: the reply has the limit in force");

	one_row();
	arg("domains", cJSON_CreateNumber(1));
	arg("format", cJSON_CreateString("csv"));
	ok(number(call(mi_nats_reg_summary), "domains_overflow_aors") == 1,
		"mi_params: nats_reg_summary: AoRs without a domain row are counted in csv");
	cn_ut_fake_end();
}
