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
 * test_map_ops.c -- the CacheDB map API (map_get / map_set / map_remove)
 * as its users rely on it.
 *
 * The contract, as cachedb_redis and cachedb_dynamodb implement it and
 * b2b_entities / b2b_logic use it:
 *   - map_set(key, subkey, pairs) sets the fields of the map at key,
 *     keeping the others; a subkey makes key a member of the group
 *     subkey.  Values keep their type (string, int32, null).
 *   - map_get(key) returns one row per map: a single pair named after the
 *     map key (is_pk) whose value is a dict of the fields; key NULL
 *     returns every map (b2b restores this way at startup).
 *   - map_remove(key, NULL) deletes the map; (key, subkey) deletes it and
 *     its group membership; (NULL, subkey) deletes every map of the group.
 *
 * Links the REAL ../cachedb_nats_native.c against an in-memory KV that
 * applies nats.c's key rules, so a key the module composes wrongly fails
 * here as it would on a broker (the test's in-memory KV; pool via
 * nats_api fakes, results freed by the core's cdb_free_rows, pkg balance
 * from the allocator's own used size).  pkg allocations are balanced: freeing a
 * result the way cdb_free_rows() does must release everything.
 *
 * The KV keeps its stream too (every put and delete is a message, one per
 * key unless a test keeps history), which the fake js_DirectGetMsg() reads
 * the way the server answers next_by_subj: map listings must find the
 * keys there, never through a consumer (kvStore_KeysWithFilters), except
 * on a stream without direct gets.
 */

#include <tap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

#include "../../../mem/mem.h"
#include "../../../pvar.h"
#include "../../../mi/mi.h"
#include "../../../cachedb/cachedb.h"
#include "../cachedb_nats.h"
#include "../cachedb_nats_native.h"
#include "../cachedb_nats_dbase.h"
#include "../cachedb_nats_expiry.h"
#include "../../nats/nats_bind.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"


/* how long a restore waits for a replica (../cachedb_nats_native.c) */
void cn_ut_map_current_wait(int s);

static int broker_up = 1;

static int f_is_connected(void) { return broker_up; }
static kvStore *f_get_kv(const char *bucket, int replicas, int history,
	int64_t ttl)
{ (void)bucket; (void)replicas; (void)history; (void)ttl;
  return (kvStore *)0x1001; }

/* ── in-memory KV with nats.c's key rules ───────────────────────── */

struct fkv { char *key; char *val; int len; int live; uint64_t rev; };
static struct fkv kvs[4096];
static int nkv;
static uint64_t kv_rev;
static int bad_keys;    /* keys the broker would have refused */

/* the bucket's stream: one message per put or delete */
enum { OP_PUT, OP_DEL, OP_PURGE, OP_MARKER_MAXAGE };
struct fmsg_log { char *key; uint64_t seq; int op; int gone; };
static struct fmsg_log slog[8192];
static int nslog;
static int keep_history;  /* 0: the stream keeps one message per key */

static void stream_append(const char *k, uint64_t seq, int op)
{
	int i;
	if (!keep_history)
		for (i = 0; i < nslog; i++)
			if (!slog[i].gone && !strcmp(slog[i].key, k))
				slog[i].gone = 1;
	slog[nslog].key = strdup(k);
	slog[nslog].seq = seq;
	slog[nslog].op = op;
	slog[nslog].gone = 0;
	nslog++;
}

/* nats.c validKey(): [-/_=.a-zA-Z0-9\\], no leading/trailing '.', no ".." */
static int key_valid(const char *k)
{
	size_t i, n = strlen(k);
	if (!n || k[0] == '.' || k[n - 1] == '.')
		return 0;
	for (i = 0; i < n; i++) {
		char c = k[i];
		if (c == '.' && k[i + 1] == '.')
			return 0;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '-' || c == '/' ||
		      c == '_' || c == '=' || c == '.' || c == '\\'))
			return 0;
	}
	return 1;
}

static struct fkv *kv_find(const char *k)
{
	int i;
	for (i = 0; i < nkv; i++)
		if (!strcmp(kvs[i].key, k))
			return &kvs[i];
	return NULL;
}

static natsStatus fake_Put(uint64_t *rev, kvStore *kv, const char *k,
	const void *data, int len)
{
	struct fkv *e;
	(void)kv;
	if (!key_valid(k)) { bad_keys++; return NATS_INVALID_ARG; }
	e = kv_find(k);
	if (!e) { e = &kvs[nkv++]; e->key = strdup(k); e->val = NULL; }
	free(e->val);
	e->val = malloc(len + 1);
	memcpy(e->val, data, len);
	e->val[len] = 0;
	e->len = len;
	e->live = 1;
	e->rev = ++kv_rev;
	stream_append(k, e->rev, OP_PUT);
	if (rev) *rev = e->rev;
	return NATS_OK;
}
static natsStatus fake_PutString(uint64_t *rev, kvStore *kv, const char *k,
	const char *v)
{ return fake_Put(rev, kv, k, v, (int)strlen(v)); }

static int get_fail_after = -1;  /* reads of a value fail after N */
static int get_none_after = -1;  /* ... or find nothing */
struct fentry { char *key; char *val; int len; uint64_t rev; };
static natsStatus fake_Get(kvEntry **out, kvStore *kv, const char *k)
{
	struct fkv *e;
	struct fentry *fe;
	(void)kv;
	if (get_fail_after == 0)
		return NATS_TIMEOUT;
	if (get_fail_after > 0)
		get_fail_after--;
	if (get_none_after == 0)
		return NATS_NOT_FOUND;
	if (get_none_after > 0)
		get_none_after--;
	if (!key_valid(k)) { bad_keys++; return NATS_INVALID_ARG; }
	e = kv_find(k);
	if (!e || !e->live)
		return NATS_NOT_FOUND;
	fe = malloc(sizeof *fe);
	fe->key = strdup(e->key);
	fe->val = malloc(e->len + 1);
	memcpy(fe->val, e->val, e->len + 1);
	fe->len = e->len;
	fe->rev = e->rev;
	*out = (kvEntry *)fe;
	return NATS_OK;
}
static int n_delete, n_purge, ttl_taken;
static natsStatus fake_Delete(kvStore *kv, const char *k)
{
	struct fkv *e;
	(void)kv;
	n_delete++;
	if (!key_valid(k)) { bad_keys++; return NATS_INVALID_ARG; }
	e = kv_find(k);
	if (e) e->live = 0;
	stream_append(k, ++kv_rev, OP_DEL);
	return NATS_OK;
}

/* a tombstone written by someone else: a purge or a server marker */
static void stream_tombstone(const char *k, int op)
{
	struct fkv *e = kv_find(k);
	if (e) e->live = 0;
	stream_append(k, ++kv_rev, op);
}
/* the purge with a TTL, published by the module itself */
static struct { char subj[256]; char op[8], rollup[8]; } purge;
static natsStatus purge_result = NATS_OK;
static jsErrCode purge_code;
static int takes_ttl;          /* allow_msg_ttl of the bucket */
static int64_t max_per_key;    /* its history */
static natsStatus fake_MsgCreate(natsMsg **m, const char *subj,
	const char *reply, const char *data, int len)
{
	(void)reply; (void)data; (void)len;
	memset(&purge, 0, sizeof purge);
	snprintf(purge.subj, sizeof purge.subj, "%s", subj);
	*m = (natsMsg *)&purge;
	return NATS_OK;
}
static natsStatus fake_HeaderSet(natsMsg *m, const char *k, const char *v)
{
	(void)m;
	if (!strcmp(k, "KV-Operation"))
		snprintf(purge.op, sizeof purge.op, "%s", v);
	else if (!strcmp(k, "Nats-Rollup"))
		snprintf(purge.rollup, sizeof purge.rollup, "%s", v);
	return NATS_OK;
}
static natsStatus fake_PublishMsg(jsPubAck **pa, jsCtx *js, natsMsg *m,
	jsPubOptions *o, jsErrCode *je)
{
	(void)pa; (void)js; (void)m;
	n_purge++;
	if (strncmp(purge.subj, "$KV.b2b.", 8) || strcmp(purge.op, "PURGE") ||
			strcmp(purge.rollup, max_per_key == 1 ? "" : "sub"))
		return NATS_INVALID_ARG;
	*je = purge_code;
	if (purge_result != NATS_OK) return purge_result;
	ttl_taken += (int)o->MsgTTL;
	stream_tombstone(purge.subj + 8, OP_PURGE);
	return NATS_OK;
}

/* subject match: '*' one token, '>' one or more trailing tokens */
static int subj_match(const char *filter, const char *key)
{
	const char *f = filter, *k = key;
	for (;;) {
		const char *fe = strchr(f, '.'), *ke = strchr(k, '.');
		size_t fl = fe ? (size_t)(fe - f) : strlen(f);
		size_t kl = ke ? (size_t)(ke - k) : strlen(k);
		if (fl == 1 && f[0] == '>')
			return 1;
		if (!(fl == 1 && f[0] == '*') && (fl != kl || strncmp(f, k, fl)))
			return 0;
		if (!fe || !ke)
			return !fe && !ke;
		f = fe + 1; k = ke + 1;
	}
}
static int n_consumer_listings;
static natsStatus fake_KeysWithFilters(kvKeysList *list, kvStore *kv,
	const char **filters, int n, const kvWatchOptions *o)
{
	int i, j;
	(void)kv; (void)o;
	n_consumer_listings++;
	list->Keys = calloc(nkv + 1, sizeof(char *));
	list->Count = 0;
	for (i = 0; i < nkv; i++) {
		if (!kvs[i].live)
			continue;
		for (j = 0; j < n; j++)
			if (subj_match(filters[j], kvs[i].key)) {
				list->Keys[list->Count++] = strdup(kvs[i].key);
				break;
			}
	}
	return NATS_OK;
}
static void fake_KeysList_Destroy(kvKeysList *list)
{
	int i;
	for (i = 0; i < list->Count; i++) free(list->Keys[i]);
	free(list->Keys);
	list->Keys = NULL; list->Count = 0;
}
static const char *fake_ValueString(const kvEntry *e)
{ return ((const struct fentry *)e)->val; }
static int fake_ValueLen(const kvEntry *e)
{ return ((const struct fentry *)e)->len; }
static const char *fake_Key(const kvEntry *e)
{ return ((const struct fentry *)e)->key; }
static uint64_t fake_Revision(const kvEntry *e)
{ return ((const struct fentry *)e)->rev; }
static void fake_Destroy(kvEntry *e)
{
	struct fentry *fe = (struct fentry *)e;
	if (!fe) return;
	free(fe->key); free(fe->val); free(fe);
}
static const char *fake_GetText(natsStatus s) { (void)s; return "fake"; }

/* ── direct get (next_by_subj) over the stream ──────────────────── */

struct fmsg { char subject[1200]; uint64_t seq; int op; };
static int n_dg, n_msg_live;    /* requests made, messages not destroyed */
static int dg_bad_req;          /* a request not on the bucket's stream */
static uint64_t dg_last_seq;    /* the sequences asked must only grow */
static natsStatus dg_status;    /* answer every request with this */
static int dg_fail_after = -1;  /* ... or fail (timeout) after N answers */

static uint64_t dg_hide_from;   /* the replica that answers lacks these */
static uint64_t dg_hide_seq;    /* ... or this one */

static natsStatus fake_DirectGet(natsMsg **out, jsCtx *js, const char *stream,
	jsOptions *opts, jsDirectGetMsgOptions *dg)
{
	static const char pfx[] = "$KV.b2b.";
	struct fmsg *m;
	int i, best = -1;
	(void)js; (void)opts;
	n_dg++;
	if (dg_status != NATS_OK)
		return dg_status;
	if (dg_fail_after >= 0 && n_dg > dg_fail_after)
		return NATS_TIMEOUT;
	if (dg->Sequence == 1)
		dg_last_seq = 0;   /* a new listing */
	if (strcmp(stream, "KV_b2b") || !dg->NextBySubject || dg->LastBySubject ||
			strncmp(dg->NextBySubject, pfx, sizeof pfx - 1) ||
			dg->Sequence <= dg_last_seq)
		dg_bad_req++;
	dg_last_seq = dg->Sequence;
	for (i = 0; i < nslog; i++)
		if (!slog[i].gone && slog[i].seq >= dg->Sequence &&
				(!dg_hide_from || slog[i].seq < dg_hide_from) &&
				slog[i].seq != dg_hide_seq &&
				subj_match(dg->NextBySubject + sizeof pfx - 1, slog[i].key) &&
				(best < 0 || slog[i].seq < slog[best].seq))
			best = i;
	if (best < 0)
		return NATS_NOT_FOUND;
	m = malloc(sizeof *m);
	snprintf(m->subject, sizeof m->subject, "%s%s", pfx, slog[best].key);
	m->seq = slog[best].seq;
	m->op = slog[best].op;
	n_msg_live++;
	*out = (natsMsg *)m;
	return NATS_OK;
}
/* the leader's last message of one key */
static int n_last, last_none;
static natsStatus last_status;
static natsStatus fake_GetLastMsg(natsMsg **out, jsCtx *js, const char *stream,
	const char *subject, jsOptions *opts, jsErrCode *e)
{
	struct fmsg *m;
	int i;
	(void)js; (void)opts; (void)e;
	n_last++;
	if (last_status != NATS_OK)
		return last_status;
	for (i = nslog - 1; i >= 0; i--)
		if (!slog[i].gone && !strcmp(slog[i].key, subject + 8))
			break;
	if (i < 0 || last_none || strcmp(stream, "KV_b2b"))
		return NATS_NOT_FOUND;
	m = calloc(1, sizeof *m);
	m->op = slog[i].op;
	n_msg_live++;
	*out = (natsMsg *)m;
	return NATS_OK;
}
/* the leader's view: replica 2 is behind for N answers (-1: all), offline, or
 * was last heard so long ago */
static int rep_behind, rep_offline, info_fail, n_info, n_info_live;
static int64_t rep_active = 1;
static int new_leader;     /* after N answers another node leads */
static natsStatus fake_StreamInfo(jsStreamInfo **si, jsCtx *js,
	const char *stream, jsOptions *o, jsErrCode *e)
{
	static jsClusterInfo cluster;
	static jsStreamConfig config;
	static jsPeerInfo peer[2], *peers[2] = { &peer[0], &peer[1] };
	jsStreamInfo *info;
	(void)js; (void)o; (void)e;
	n_info++;
	if (strcmp(stream, "KV_b2b"))
		return NATS_NOT_FOUND;
	if (info_fail)
		return NATS_TIMEOUT;
	memset(peer, 0, sizeof peer);
	peer[0].Current = true;
	peer[0].Active = 1;
	peer[1].Current = !rep_behind && !rep_offline;
	peer[1].Lag = rep_behind ? 7 : 0;
	peer[1].Active = rep_behind ? rep_active : 1;
	peer[1].Offline = rep_offline;
	if (rep_behind > 0)
		rep_behind--;
	cluster.Leader = new_leader && !--new_leader ? "n2" : "n1";
	cluster.Replicas = peers;
	cluster.ReplicasLen = 2;
	info = calloc(1, sizeof *info);
	info->Cluster = &cluster;
	memset(&config, 0, sizeof config);
	config.AllowMsgTTL = takes_ttl;
	config.MaxMsgsPerSubject = max_per_key;
	info->Config = &config;
	n_info_live++;
	*si = info;
	return NATS_OK;
}
/* its keys under a filter, by name, page_max at a time; after N answers the
 * replica that answers has caught up.  n_total counts the lists of all maps. */
static int n_total, total_heals, total_none, total_slow, total_grows;
static int page_max = 100000;
static char *total_data;
static natsStatus fake_RequestString(natsMsg **reply, natsConnection *nc,
	const char *subj, const char *str, int64_t timeout)
{
	char filter[128], *names, *p;
	const char *o;
	int i, j, count = 0, got = 0, offset;
	(void)nc; (void)timeout;
	if (strcmp(subj, "$JS.API.STREAM.INFO.KV_b2b") ||
			!(o = strstr(str, "\"offset\":")) ||
			sscanf(str, "{\"subjects_filter\":\"$KV.b2b.%127[^\"]", filter) != 1)
		return NATS_NO_RESPONDERS;
	if (total_slow && total_slow--)
		return NATS_TIMEOUT;
	offset = atoi(o + 9);
	if (!offset && strchr(filter, '>'))
		n_total++;
	p = names = malloc(nkv * 128 + 1);
	*p = '\0';
	for (i = 0; i < nkv; i++) {
		for (j = 0; j < nslog && (slog[j].gone ||
				strcmp(slog[j].key, kvs[i].key)); j++);
		if (j == nslog || !subj_match(filter, kvs[i].key))
			continue;
		if (count++ >= offset && got < page_max)
			p += snprintf(p, 128, "%s\"$KV.b2b.%s\":1", got++ ? "," : "",
				kvs[i].key);
	}
	if (total_heals && !--total_heals)
		dg_hide_from = 0;
	if (offset && total_grows)
		count++;
	free(total_data);
	total_data = malloc(p - names + 256);
	sprintf(total_data, total_none ? "{\"type\":\"x\"}" :
		"{\"type\":\"x\",\"total\":%d,\"offset\":1,\"config\":{\"subjects\":"
		"[\"$KV.b2b.>\"]},\"state\":{\"messages\":9,\"subjects\":{%s},"
		"\"consumer_count\":0}}", count, names);
	free(names);
	*reply = calloc(1, sizeof(struct fmsg));
	n_msg_live++;
	return NATS_OK;
}
static natsConnection *fake_conn(void) { return (natsConnection *)&n_total; }
static const char *fake_TotalData(const natsMsg *m)
{ (void)m; return total_data; }
static int fake_TotalLen(const natsMsg *m)
{ (void)m; return strlen(total_data); }
static void fake_StreamInfo_Destroy(jsStreamInfo *si)
{ if (si) { n_info_live--; free(si); } }
static natsStatus fake_DGOptsInit(jsDirectGetMsgOptions *o)
{ memset(o, 0, sizeof *o); return NATS_OK; }
static const char *fake_MsgSubject(const natsMsg *msg)
{ return ((const struct fmsg *)msg)->subject; }
static uint64_t fake_MsgSeq(natsMsg *msg)
{ return ((struct fmsg *)msg)->seq; }
static natsStatus fake_HeaderGet(natsMsg *msg, const char *key, const char **v)
{
	int op = ((struct fmsg *)msg)->op;
	if (!strcmp(key, "KV-Operation") && (op == OP_DEL || op == OP_PURGE)) {
		*v = op == OP_DEL ? "DEL" : "PURGE";
		return NATS_OK;
	}
	if (!strcmp(key, "Nats-Marker-Reason") && op == OP_MARKER_MAXAGE) {
		*v = "MaxAge";
		return NATS_OK;
	}
	return NATS_NOT_FOUND;
}
static void fake_MsgDestroy(natsMsg *msg)
{
	if (!msg || msg == (natsMsg *)&purge) return;
	n_msg_live--;
	free(msg);
}


static int live_keys(void)
{
	int i, n = 0;
	for (i = 0; i < nkv; i++) n += kvs[i].live;
	return n;
}

/* ── result lookups the way b2b reads a result (the core frees it) ── */


/* the map pair of the row whose map key is @name (NULL if absent) */
static cdb_pair_t *find_map(cdb_res_t *res, const char *name, int name_len)
{
	struct list_head *a;
	list_for_each(a, &res->rows) {
		cdb_row_t *row = list_entry(a, cdb_row_t, list);
		cdb_pair_t *p;
		if (list_empty(&row->dict))
			continue;
		p = list_last_entry(&row->dict, cdb_pair_t, list);
		if (p->key.name.len == name_len &&
		    !memcmp(p->key.name.s, name, name_len))
			return p;
	}
	return NULL;
}
static cdb_pair_t *find_field(cdb_pair_t *map, const char *name)
{
	struct list_head *a;
	if (!map || map->val.type != CDB_DICT)
		return NULL;
	list_for_each(a, &map->val.val.dict) {
		cdb_pair_t *q = list_entry(a, cdb_pair_t, list);
		if (q->key.name.len == (int)strlen(name) &&
		    !memcmp(q->key.name.s, name, q->key.name.len))
			return q;
	}
	return NULL;
}
static int field_count(cdb_pair_t *map)
{
	struct list_head *a;
	int n = 0;
	if (!map || map->val.type != CDB_DICT)
		return -1;
	list_for_each(a, &map->val.val.dict) n++;
	return n;
}
static int is_str(cdb_pair_t *f, const char *v, int len)
{ return f && f->val.type == CDB_STR && f->val.val.st.len == len &&
         (len == 0 || !memcmp(f->val.val.st.s, v, len)); }
static int is_int(cdb_pair_t *f, int v)
{ return f && f->val.type == CDB_INT32 && f->val.val.i32 == v; }

/* build a dict of pairs: "s:name=value", "i:name=123", "n:name" */
static void mk_pairs(cdb_dict_t *d, int n, const char **spec)
{
	int i;
	INIT_LIST_HEAD(d);
	for (i = 0; i < n; i++) {
		const char *s = spec[i], *eq = strchr(s + 2, '=');
		cdb_pair_t *p;
		p = cn_ut_mk_pair(s + 2,
			eq ? (int)(eq - (s + 2)) : (int)strlen(s + 2), NULL, 0);
		if (s[0] == 's') {
			p->val.type = CDB_STR;
			p->val.val.st.s = (char *)eq + 1;
			p->val.val.st.len = (int)strlen(eq + 1);
		} else if (s[0] == 'i') {
			p->val.type = CDB_INT32;
			p->val.val.i32 = atoi(eq + 1);
		} else
			p->val.type = CDB_NULL;
		list_add_tail(&p->list, d);
	}
}
static void free_pairs(cdb_dict_t *d)
{
	struct list_head *a, *b;
	list_for_each_safe(a, b, d) {
		cdb_pair_t *p = list_entry(a, cdb_pair_t, list);
		list_del(&p->list);
		pkg_free(p);
	}
}

#define ASSERT(cond, msg) do { \
	if (!(cond)) { fail("map_ops: %s", msg); } \
	else         { pass("map_ops: %s", msg);            } \
} while (0)

static cachedb_con *con;

static int set(const char *key, int key_len, const char *group, int n,
	const char **spec)
{
	str k = { (char *)key, key_len }, g = { (char *)group,
		group ? (int)strlen(group) : 0 };
	cdb_dict_t d;
	int rc;
	mk_pairs(&d, n, spec);
	rc = nats_cache_map_set(con, &k, group ? &g : NULL, &d);
	free_pairs(&d);
	return rc;
}
static int del(const char *key, const char *group)
{
	str k = { (char *)key, key ? (int)strlen(key) : 0 };
	str g = { (char *)group, group ? (int)strlen(group) : 0 };
	return nats_cache_map_remove(con, key ? &k : NULL, group ? &g : NULL);
}

#define pkg_live ((long)PKG_GET_USED())

void cn_ut_map_ops(void)
{
	nats_cachedb_con ncon;
	cachedb_con c;
	cdb_res_t res;
	str k;
	cdb_pair_t *m, *f;
	long base;
	int rc;
	static char big[10000];
	const char *odd = "b2be$1$tag.with.dots:and sp\\ce=x*>";
	int odd_len = (int)strlen(odd);
	cn_ut_fake_begin();
	nats_api.pool_is_connected = f_is_connected;
	nats_api.pool_get_kv = f_get_kv;

	nats_dl.kvStore_Put = fake_Put;
	nats_dl.kvStore_PutString = fake_PutString;
	nats_dl.kvStore_Get = fake_Get;
	nats_dl.kvStore_Delete = fake_Delete;
	nats_dl.kvStore_KeysWithFilters = fake_KeysWithFilters;
	nats_dl.kvKeysList_Destroy = fake_KeysList_Destroy;
	nats_dl.kvEntry_ValueString = fake_ValueString;
	nats_dl.kvEntry_ValueLen = fake_ValueLen;
	nats_dl.kvEntry_Key = fake_Key;
	nats_dl.kvEntry_Revision = fake_Revision;
	nats_dl.kvEntry_Destroy = fake_Destroy;
	nats_dl.natsStatus_GetText = fake_GetText;
	nats_dl.js_DirectGetMsg = fake_DirectGet;
	nats_dl.js_GetStreamInfo = fake_StreamInfo;
	nats_dl.js_GetLastMsg = fake_GetLastMsg;
	nats_dl.jsStreamInfo_Destroy = fake_StreamInfo_Destroy;
	nats_dl.natsConnection_RequestString = fake_RequestString;
	nats_api.pool_get = fake_conn;
	nats_dl.natsMsg_GetData = fake_TotalData;
	nats_dl.natsMsg_GetDataLength = fake_TotalLen;
	nats_dl.jsDirectGetMsgOptions_Init = fake_DGOptsInit;
	nats_dl.natsMsg_GetSubject = fake_MsgSubject;
	nats_dl.natsMsg_GetSequence = fake_MsgSeq;
	nats_dl.natsMsgHeader_Get = fake_HeaderGet;
	nats_dl.natsMsg_Destroy = fake_MsgDestroy;

	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)0x1001;
	ncon.bucket_name = "b2b";
	memset(&c, 0, sizeof c);
	c.data = &ncon;
	con = &c;

	/* keys of other users of the bucket: never part of any map */
	fake_PutString(NULL, NULL, "json_alice", "{}");
	fake_PutString(NULL, NULL, "call.123", "x");
	base = pkg_live;

	diag("map_set / map_get of one map:");
	{
		const char *p1[] = { "s:a=x", "i:b=7", "n:c" };
		ASSERT(set("K1", 2, NULL, 3, p1) == 0, "map_set K1 {a, b, c}");
	}
	k.s = "K1"; k.len = 2;
	rc = nats_cache_map_get(con, &k, &res);
	ASSERT(rc == 0 && res.count == 1, "map_get(K1): one row per map");
	m = find_map(&res, "K1", 2);
	ASSERT(m && m->key.is_pk && m->val.type == CDB_DICT,
		"the row is the map key (is_pk) holding a dict");
	ASSERT(field_count(m) == 3, "with the three fields");
	ASSERT(is_str(find_field(m, "a"), "x", 1), "string field keeps its value");
	ASSERT(is_int(find_field(m, "b"), 7), "int32 field comes back as int32");
	f = find_field(m, "c");
	ASSERT(f && f->val.type == CDB_NULL, "null field comes back as null");
	cdb_free_rows(&res);
	ASSERT(pkg_live == base, "result freed like cdb_free_rows: no leak");

	diag("map_set updates fields, keeps the others:");
	{
		const char *p2[] = { "i:b=8", "s:d=" };
		ASSERT(set("K1", 2, NULL, 2, p2) == 0, "map_set K1 {b=8, d=\"\"}");
	}
	nats_cache_map_get(con, &k, &res);
	m = find_map(&res, "K1", 2);
	ASSERT(field_count(m) == 4, "four fields now");
	ASSERT(is_str(find_field(m, "a"), "x", 1), "a untouched");
	ASSERT(is_int(find_field(m, "b"), 8), "b updated");
	ASSERT(is_str(find_field(m, "d"), "", 0), "empty string is a string, not null");
	cdb_free_rows(&res);
	{
		const char *p3[] = { "n:a" };
		set("K1", 2, NULL, 1, p3);
	}
	nats_cache_map_get(con, &k, &res);
	f = find_field(find_map(&res, "K1", 2), "a");
	ASSERT(f && f->val.type == CDB_NULL, "setting a field to null clears it");
	cdb_free_rows(&res);

	diag("map_get(NULL) returns every map, and only maps:");
	{
		const char *p4[] = { "s:a=y" };
		const char *p5[] = { "s:x.y:z\\w=v.v", "i:min=-2147483648",
			"i:max=2147483647" };
		ASSERT(set("K2", 2, "G", 1, p4) == 0, "map_set K2 in group G");
		ASSERT(set(odd, odd_len, NULL, 3, p5) == 0,
			"map_set with '.', ':', '\\\\', '=', '*', '>', ' ' in key and field");
	}
	rc = nats_cache_map_get(con, NULL, &res);
	ASSERT(rc == 0, "map_get(NULL) succeeds (b2b restore)");
	ASSERT(res.count == 3, "three maps, the other keys of the bucket excluded");
	ASSERT(find_map(&res, "K1", 2) && find_map(&res, "K2", 2),
		"K1 and K2 present");
	m = find_map(&res, odd, odd_len);
	ASSERT(m != NULL, "odd map key round-trips byte-exact");
	ASSERT(is_str(find_field(m, "x.y:z\\w"), "v.v", 3), "odd field name round-trips");
	ASSERT(is_int(find_field(m, "min"), INT_MIN) && is_int(find_field(m, "max"), INT_MAX),
		"int32 limits round-trip");
	cdb_free_rows(&res);
	ASSERT(pkg_live == base, "no leak after map_get(NULL)");
	{
		/* values that are not well-formed int32 are skipped, not misread */
		const char *junk[] = { "I", "I-", "I12x", "I2147483648",
			"I-2147483649", "I99999999999", "Q1" };
		size_t j;
		str kk = { "J", 1 };
		for (j = 0; j < sizeof junk / sizeof junk[0]; j++) {
			char sub[32];
			snprintf(sub, sizeof sub, "_map.J.f%zu", j);
			fake_PutString(NULL, NULL, sub, junk[j]);
		}
		nats_cache_map_get(con, &kk, &res);
		m = find_map(&res, "J", 1);
		ASSERT(m && field_count(m) == 0,
			"malformed or out-of-range stored values are skipped");
		cdb_free_rows(&res);
		for (j = 0; j < sizeof junk / sizeof junk[0]; j++) {
			char sub[32];
			snprintf(sub, sizeof sub, "_map.J.f%zu", j);
			fake_Delete(NULL, sub);
		}
	}
	ASSERT(bad_keys == 0, "every composed key is a valid NATS KV key");

	diag("binary-safe values:");
	memset(big, 'v', sizeof big);
	big[5] = '\0';
	{
		str kk = { "K3", 2 };
		cdb_dict_t d;
		cdb_pair_t *p = cn_ut_mk_pair("blob", 4, NULL, 0);
		p->val.type = CDB_STR;
		p->val.val.st.s = big;
		p->val.val.st.len = sizeof big;
		INIT_LIST_HEAD(&d);
		list_add_tail(&p->list, &d);
		ASSERT(nats_cache_map_set(con, &kk, NULL, &d) == 0,
			"10000-byte value with an embedded NUL stored");
		free_pairs(&d);
		nats_cache_map_get(con, &kk, &res);
		ASSERT(is_str(find_field(find_map(&res, "K3", 2), "blob"), big, sizeof big),
			"and read back whole");
		cdb_free_rows(&res);
	}

	diag("map_remove:");
	{
		const char *p6[] = { "s:a=1" };
		set("K4", 2, "G2", 1, p6);
		set("K5", 2, "G2", 1, p6);
		set("K6", 2, NULL, 1, p6);
	}
	ASSERT(del("K2", "G") == 0, "map_remove(K2, G)");
	ASSERT(del(NULL, "G2") == 0, "map_remove(NULL, G2): the whole group");
	nats_cache_map_get(con, NULL, &res);
	ASSERT(!find_map(&res, "K2", 2), "K2 gone");
	ASSERT(!find_map(&res, "K4", 2) && !find_map(&res, "K5", 2),
		"K4 and K5 (group G2) gone");
	ASSERT(find_map(&res, "K6", 2) && find_map(&res, "K1", 2),
		"maps outside the group kept");
	cdb_free_rows(&res);
	ASSERT(del("K1", NULL) == 0, "map_remove(K1, NULL)");
	k.s = "K1"; k.len = 2;
	nats_cache_map_get(con, &k, &res);
	ASSERT(res.count == 0, "K1 gone");
	cdb_free_rows(&res);
	ASSERT(del(odd, NULL) == 0 && del("K3", NULL) == 0 && del("K6", NULL) == 0,
		"remove the rest");
	ASSERT(live_keys() == 2,
		"only the two foreign keys remain: no field or group entry left behind");
	ASSERT(del(NULL, "G2") == 0, "removing an empty group is not an error");

	diag("listing: direct gets, never a consumer:");
	ASSERT(n_consumer_listings == 0 && n_dg > 0,
		"every map_get / map_remove above listed with direct gets only");
	ASSERT(dg_bad_req == 0,
		"each on stream KV_b2b, next_by_subj under $KV.b2b., sequences growing");
	ASSERT(n_msg_live == 0, "every message a direct get returned is destroyed");
	base = pkg_live;
	{
		/* the stream keeps every message: the last one of a key decides */
		const char *pa[] = { "s:a=1" }, *pb[] = { "s:a=2", "s:b=1" };
		keep_history = 1;
		set("H", 1, NULL, 1, pa);
		set("H", 1, NULL, 2, pb);
		fake_Delete(NULL, "_map.H.b");
		fake_PutString(NULL, NULL, "_map.H.c", "S3");
		fake_Delete(NULL, "_map.H.c");
		fake_PutString(NULL, NULL, "_map.H.c", "S4");
		k.s = "H"; k.len = 1;
		nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "H", 1);
		ASSERT(m && field_count(m) == 2 && is_str(find_field(m, "a"), "2", 1) &&
			is_str(find_field(m, "c"), "4", 1) && !find_field(m, "b"),
			"history: a key listed once, by its last message (put, put / put, del / del, put)");
		cdb_free_rows(&res);
		keep_history = 0;
	}
	{
		const char *pt[] = { "s:x=1", "s:y=2", "s:z=3" };
		set("T", 1, NULL, 3, pt);
		stream_tombstone("_map.T.x", OP_PURGE);
		stream_tombstone("_map.T.y", OP_MARKER_MAXAGE);
		k.s = "T"; k.len = 1;
		nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "T", 1);
		ASSERT(m && field_count(m) == 1 && find_field(m, "z"),
			"a key purged (KV-Operation: PURGE) or expired (Nats-Marker-Reason) is not listed");
		cdb_free_rows(&res);
	}
	{
		int before = n_consumer_listings;
		dg_status = NATS_NO_RESPONDERS;
		k.s = "T"; k.len = 1;
		rc = nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "T", 1);
		ASSERT(rc == 0 && n_consumer_listings == before + 1 &&
			m && field_count(m) == 1 && find_field(m, "z"),
			"a stream without direct gets (no responders) is listed through a consumer");
		cdb_free_rows(&res);
		dg_status = NATS_OK;
	}
	{
		const char *pe[] = { "s:p=1", "s:q=2", "s:r=3" };
		set("E", 1, NULL, 3, pe);
		dg_fail_after = n_dg + 1;   /* one message, then a timeout */
		k.s = "E"; k.len = 1;
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == -1 && res.count == 0,
			"a listing that fails half way fails the map_get");
		cdb_free_rows(&res);
		dg_fail_after = n_dg + 1;
		ASSERT(del("E", NULL) == -1 && kv_find("_map.E.p")->live,
			"... and the map_remove, before deleting anything");
		dg_fail_after = -1;
		get_fail_after = 1;         /* the listing is good, a value is not */
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == -1 && res.count == 0 && list_empty(&res.rows),
			"a value that cannot be read fails the map_get: no map in part");
		get_fail_after = -1;
		ASSERT(n_msg_live == 0, "no message left undestroyed by a failed listing");
		ASSERT(del("E", NULL) == 0 && del("T", NULL) == 0 && del("H", NULL) == 0,
			"remove the listing maps");
	}
	ASSERT(pkg_live == base, "listing: pkg balance back to its start");
	ASSERT(live_keys() == 2, "listing: only the two foreign keys remain");

	diag("every map: not without what the leader has:");
	{
		const char *p1[] = { "s:a=1", "s:b=2" };
#define GET_ALL() (cdb_free_rows(&res), n_info = n_total = 0, \
			n_last = 0, nats_cache_map_get(con, NULL, &res))
#define ALL_READ(n) (rc == 0 && res.count == 2 && n_total == (n))
		set("R1", 2, NULL, 2, p1);
		set("R2", 2, NULL, 2, p1);
		fake_Delete(NULL, "_map.R2.b");      /* its marker is a key too */
		cdb_res_init(&res);
		rep_behind = 2;
		rc = GET_ALL();
		ASSERT(ALL_READ(1) && n_info == 4 && n_last == 0,
			"a replica that is behind for two answers is waited for");
		rep_offline = 1;
		rc = GET_ALL();
		ASSERT(ALL_READ(1) && n_info == 2, "one that is offline is not");
		rep_offline = 0;
		rep_behind = -1;
		rep_active = 6000000000LL;
		rc = GET_ALL();
		ASSERT(ALL_READ(1) && n_info == 2,
			"nor one that is behind and was not heard for 6 s");
		rep_behind = 1;
		rc = GET_ALL();
		ASSERT(ALL_READ(2),
			"one that came back while the maps were read: read again");
		cn_ut_map_current_wait(0);
		rep_behind = -1;
		rep_active = 0;
		rc = GET_ALL();
		ASSERT(ALL_READ(1), "one never heard is not waited for in the end");
		rep_active = 1;
		rc = GET_ALL();
		ASSERT(ALL_READ(1), "nor one that stays behind, if all keys are there");
		rep_behind = 0;
		info_fail = 1;
		rc = GET_ALL();
		ASSERT(ALL_READ(1), "nor a leader that does not tell of its replicas");
		info_fail = 0;
		dg_hide_from = kv_rev - 2;    /* the live R2.a is missing */
		total_heals = 1;
		rc = GET_ALL();
		ASSERT(ALL_READ(2), "a live key of the leader is missing: read again");
		dg_hide_from = kv_rev - 2;
		rc = GET_ALL();
		ASSERT(rc == -1 && n_total == 3 && res.count == 0 &&
			list_empty(&res.rows), "three times fail the map_get");
		dg_hide_from = 0;
		get_none_after = 1;
		rc = GET_ALL();
		ASSERT(rc == -1 && res.count == 0,
			"a value 'not found' that the leader has counts as missing");
		get_none_after = -1;
		total_none = 1;
		rc = GET_ALL();
		ASSERT(rc == -1 && n_total == 3, "no names from the leader fail it");
		total_none = 0;
		total_slow = 2;
		rc = GET_ALL();
		ASSERT(ALL_READ(1), "two requests without an answer do not");
		new_leader = 2;
		rc = GET_ALL();
		ASSERT(ALL_READ(2), "another leader after the reading: read again");

		dg_hide_seq = kv_rev;         /* the marker, on the leader only */
		rc = GET_ALL();
		ASSERT(ALL_READ(1) && n_last == 2 &&
			field_count(find_map(&res, "R1", 2)) == 2,
			"a marker that the leader has and others lack: every map is read");
		last_none = 1;
		rc = GET_ALL();
		ASSERT(ALL_READ(1) && n_last == 1,
			"a key that the leader no longer has is no loss");
		last_none = 0;
		dg_hide_seq = 0;
		dg_hide_from = kv_rev - 4;    /* the reading finds none of the five */
		last_status = NATS_TIMEOUT;
		rc = GET_ALL();
		ASSERT(rc == -1 && n_last == 3 && n_total == 3,
			"the bus goes away in the comparison: one request each time");
		last_status = NATS_OK;
		dg_hide_from = 0;
		dg_hide_seq = kv_rev - 2;     /* R2.a, alive; R2.b's marker is read */
		rc = GET_ALL();
		ASSERT(rc == -1 && n_total == 3 && res.count == 0,
			"a live key that only the leader has fails it");
		dg_hide_seq = 0;

		page_max = 3;
		rc = GET_ALL();
		ASSERT(ALL_READ(1) && n_last == 0, "names in many pages");
		dg_hide_seq = kv_rev - 2;
		rc = GET_ALL();
		ASSERT(rc == -1, "a live key of the last page is missed too");
		dg_hide_seq = 0;
		total_grows = 1;
		rc = GET_ALL();
		ASSERT(rc == -1 && n_total == 3, "pages that do not fit fail it");
		total_grows = 0;
		page_max = 100000;
		cn_ut_map_current_wait(30);
		rc = GET_ALL();
		ASSERT(ALL_READ(1), "and the next one brings every map");
		cdb_free_rows(&res);
		ASSERT(n_info_live == 0, "every answer of the leader is destroyed");
		del("R1", NULL); del("R2", NULL);
		ASSERT(pkg_live == base, "no leak");
	}

	diag("no aliasing, no wildcard injection:");
	{
		const char *pa[] = { "s:c=1" }, *pb[] = { "s:b.c=2" };
		cdb_pair_t *ma, *mb;
		set("a.b", 3, NULL, 1, pa);
		set("a", 1, NULL, 1, pb);
		nats_cache_map_get(con, NULL, &res);
		ma = find_map(&res, "a.b", 3);
		mb = find_map(&res, "a", 1);
		ASSERT(ma && mb && field_count(ma) == 1 && field_count(mb) == 1,
			"map 'a.b' field 'c' and map 'a' field 'b.c' stay distinct");
		cdb_free_rows(&res);
		ASSERT(del(">", NULL) == 0 && del("*", NULL) == 0 &&
			del(NULL, ">") == 0 && del(NULL, "*") == 0,
			"removing map or group '>' / '*' succeeds");
		nats_cache_map_get(con, NULL, &res);
		ASSERT(res.count == 2, "... and deletes nothing else");
		cdb_free_rows(&res);
		del("a.b", NULL);
		del("a", NULL);
		ASSERT(live_keys() == 2, "back to the two foreign keys");
	}

	diag("the marker of a removed field (map_marker_ttl):");
	{
		const char *pm[] = { "s:a=1", "s:b=2" };

		n_delete = n_purge = 0;
		set("M", 1, "GM", 2, pm);
		ASSERT(del(NULL, "GM") == 0 && n_delete == 3 && n_purge == 0,
			"no map_marker_ttl: plain deletes");

		nats_dl.natsMsg_Create = fake_MsgCreate;
		nats_dl.natsMsgHeader_Set = fake_HeaderSet;
		nats_dl.js_PublishMsg = fake_PublishMsg;
		nats_map_marker_ttl = 10;
		takes_ttl = 1;
		max_per_key = 5;
		n_info = 0;
		set("M", 1, "GM", 2, pm);
		ASSERT(del(NULL, "GM") == 0 && n_delete == 3 && n_purge == 3 &&
			ttl_taken == 3 * 10000,
			"each field and the membership purged, with a TTL in ms");
		ASSERT(n_info == 1, "... and the bucket was asked once");
		k.s = "M"; k.len = 1;
		nats_cache_map_get(con, &k, &res);
		ASSERT(res.count == 0, "... and the map is gone");
		cdb_free_rows(&res);
		set("M", 1, "GM", 2, pm);
		ASSERT(del("M", "GM") == 0 && n_delete == 3 && n_purge == 6,
			"a map with its group: the same");

		set("M", 1, NULL, 2, pm);
		purge_result = NATS_TIMEOUT;
		ASSERT(del("M", NULL) == -1 && n_delete == 3 && n_purge == 8,
			"no answer: a failure, not a refusal");
		purge_result = NATS_ERR;
		purge_code = 10077;
		ASSERT(del("M", NULL) == -1 && n_delete == 3 && n_purge == 10,
			"another error of the server: a failure, not a refusal");
		purge_result = NATS_OK;
		purge_code = 0;

		/* a server before 2.11 would take the purge and ignore its TTL */
		takes_ttl = 0;
		ncon.key_ttl = 0;
		n_info = 0;
		ASSERT(del("M", NULL) == 0 && n_delete == 5 && n_purge == 10 &&
			!kv_find("_map.M.a")->live && !kv_find("_map.M.b")->live,
			"a bucket without allow_msg_ttl: plain deletes");
		ASSERT(n_info == 1, "... asked once, not for each field");
		ASSERT(strstr(cn_ut_fake_log(), "nats kv edit b2b --marker-ttl 1s") != NULL,
			"... and a warning with the command for a history over 1");
		takes_ttl = 1;
		max_per_key = 1;
		ncon.key_ttl = 0;
		set("M", 1, NULL, 2, pm);
		ASSERT(del("M", NULL) == 0 && n_delete == 5 && n_purge == 12,
			"a history of 1: purged with a TTL, without the rollup");
		nats_map_marker_ttl = 0;
	}

	diag("map_set: the options of a pair:");
	{
		const char *pu[] = { "s:a=1", "s:b=2" };
		str kk = { "KU", 2 };
		cdb_dict_t d;
		cdb_pair_t *p;

		set("KU", 2, NULL, 2, pu);
		mk_pairs(&d, 1, pu);
		p = list_entry(d.next, cdb_pair_t, list);
		p->unset = 1;
		ASSERT(nats_cache_map_set(con, &kk, NULL, &d) == 0 &&
			!kv_find("_map.KU.a")->live && kv_find("_map.KU.b")->live,
			"unset removes the field, and only that one");
		p->unset = 0;
		p->ttl = 30;
		ASSERT(nats_cache_map_set(con, &kk, NULL, &d) == -1 &&
			!kv_find("_map.KU.a")->live,
			"a TTL is refused, nothing is stored for ever");
		p->ttl = 0;
		p->subkey.s = "x";
		p->subkey.len = 1;
		ASSERT(nats_cache_map_set(con, &kk, NULL, &d) == -1 &&
			!kv_find("_map.KU.a")->live,
			"a subkey is refused, the field is not overwritten");
		free_pairs(&d);
		del("KU", NULL);
	}

	diag("bad calls:");
	ASSERT(del(NULL, NULL) == -1, "map_remove(NULL, NULL) refused");
	{
		const char *p7[] = { "s:a=1" };
		ASSERT(set("", 0, NULL, 1, p7) == -1, "empty map key refused");
	}
	{
		str kk = { "K7", 2 };
		cdb_dict_t d;
		cdb_pair_t *p = cn_ut_mk_pair("sub", 3, NULL, 0);
		p->val.type = CDB_DICT;
		INIT_LIST_HEAD(&p->val.val.dict);
		INIT_LIST_HEAD(&d);
		list_add_tail(&p->list, &d);
		ASSERT(nats_cache_map_set(con, &kk, NULL, &d) == -1,
			"a nested dict value is refused");
		free_pairs(&d);
	}
	ASSERT(nats_cache_map_get(con, NULL, NULL) == -1, "map_get without res refused");
	broker_up = 0;
	res.count = 99;
	rc = nats_cache_map_get(con, NULL, &res);
	ASSERT(rc == -1 && res.count == 0 && list_empty(&res.rows),
		"broker down: map_get fails with an initialised, empty result");
	broker_up = 1;
	ASSERT(pkg_live == base, "pkg balance back to the start");
	free(total_data);
	cn_ut_fake_end();
}
