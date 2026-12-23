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
 *     returns every map.
 *   - map_foreach(prefix, f) gives f each map whose key starts with prefix,
 *     holding one map at a time (b2b restores this way at startup).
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
 * key unless a test keeps history).  The fake STREAM.INFO gives its keys and
 * last sequence, as the leader does; the fake direct get answers multi_last
 * the way a server does, as a replica that may be behind: map listings must
 * notice that, and never use a consumer (kvStore_KeysWithFilters).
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


/* the limits of a listing, made small (../cachedb_nats_native.c) */
void cn_ut_map_limits(int info_page, int read_keys, int pause_us);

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
/* gone: the sequence that replaced it (1: expired), 0 while it is there */
struct fmsg_log { char *key; uint64_t seq, gone; int op;
	char *val; int len; };
static struct fmsg_log slog[8192];
static int nslog;
static int keep_history;  /* 0: the stream keeps one message per key */

static struct fkv *kv_find(const char *k);
static void stream_append(const char *k, uint64_t seq, int op)
{
	struct fkv *e;
	int i;
	if (!keep_history)
		for (i = 0; i < nslog; i++)
			if (!slog[i].gone && !strcmp(slog[i].key, k))
				slog[i].gone = seq;
	slog[nslog].key = strdup(k);
	slog[nslog].seq = seq;
	slog[nslog].op = op;
	slog[nslog].gone = 0;
	if (op == OP_PUT && (e = kv_find(k))) {
		slog[nslog].val = malloc(e->len + 1);
		memcpy(slog[nslog].val, e->val, e->len + 1);
		slog[nslog].len = e->len;
	}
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

static int n_get;
struct fentry { char *key; char *val; int len; uint64_t rev; };
static natsStatus fake_Get(kvEntry **out, kvStore *kv, const char *k)
{
	struct fkv *e;
	struct fentry *fe;
	(void)kv;
	n_get++;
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
static int n_delete, n_purge_ttl;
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

static natsStatus fake_Purge(kvStore *kv, const char *k,
	const kvPurgeOptions *o)
{
	(void)kv;
	if (!key_valid(k)) { bad_keys++; return NATS_INVALID_ARG; }
	n_purge_ttl += o && o->TTL > 0;
	stream_tombstone(k, OP_PURGE);
	return NATS_OK;
}
/* the bucket's stream, from its leader: whether it takes per-message TTLs
 * and direct gets, the keys of a filter and the last sequence */
static int stream_msg_ttl, n_stream_info;
static int allow_direct = 1;
static int n_names, n_info_live;
static int names_fail;
static void (*at_names)(void);     /* run before each list of the keys */
static int subj_match(const char *filter, const char *key);
static natsStatus fake_OptionsInit(jsOptions *o)
{ memset(o, 0, sizeof *o); return NATS_OK; }
static natsStatus fake_StreamInfo(jsStreamInfo **si, jsCtx *js,
	const char *stream, jsOptions *o, jsErrCode *e)
{
	static jsStreamConfig cfg;
	jsStreamInfo *info;
	jsStreamStateSubjects *subjects;
	char filter[2600], *p = filter;
	const char *f;
	int i;

	(void)js; (void)e;
	if (strcmp(stream, "KV_b2b"))
		return NATS_NOT_FOUND;
	cfg.AllowMsgTTL = stream_msg_ttl;
	cfg.AllowRollup = 1;
	cfg.AllowDirect = allow_direct;
	if (!o) {
		n_stream_info++;
	} else {
		n_names++;
		if (at_names)
			at_names();
		if (names_fail)
			return NATS_TIMEOUT;
	}
	info = calloc(1, sizeof *info);
	info->Config = &cfg;
	info->State.LastSeq = kv_rev;
	info->State.Msgs = nslog;
	n_info_live++;
	*si = info;
	f = o ? o->Stream.Info.SubjectsFilter : NULL;
	if (!f || strncmp(f, "$KV.b2b.", 8))
		return NATS_OK;
	for (f += 8; *f; f++) {   /* it goes into a JSON string as it is */
		if (*f == '\\')
			f++;
		*p++ = *f;
	}
	*p = '\0';
	/* each key once, in no useful order */
	subjects = calloc(1, sizeof *subjects);
	subjects->List = calloc(nkv + 1, sizeof *subjects->List);
	for (i = nkv - 1; i >= 0; i--) {
		int j;
		char *subject;
		for (j = 0; j < nslog && (slog[j].gone ||
				strcmp(slog[j].key, kvs[i].key)); j++);
		if (j == nslog || !subj_match(filter, kvs[i].key))
			continue;
		subject = malloc(strlen(kvs[i].key) + 9);
		sprintf(subject, "$KV.b2b.%s", kvs[i].key);
		subjects->List[subjects->Count++].Subject = subject;
	}
	if (subjects->Count) {
		info->State.Subjects = subjects;
	} else {
		free(subjects->List);
		free(subjects);
	}
	return NATS_OK;
}
static void fake_StreamInfo_Destroy(jsStreamInfo *si)
{
	int i;
	if (!si) return;
	n_info_live--;
	if (si->State.Subjects) {
		for (i = 0; i < si->State.Subjects->Count; i++)
			free((char *)si->State.Subjects->List[i].Subject);
		free(si->State.Subjects->List);
		free(si->State.Subjects);
	}
	free(si);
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

/* ── direct get of the last message of each key (multi_last) ─────── */

/* one message of an answer; status: the closing one */
struct fmsg {
	const char *status;
	char subject[1200], seq_s[24], pending[24], last[24], upto[24];
	int op, len;
	char *val;
	struct fmsg *next;
};
static struct fmsg *answer;     /* the messages not read yet */
static int n_req, n_msg_live;   /* requests made, messages not destroyed */
static int n_sub_live;          /* subscriptions and inboxes not destroyed */
static int req_bad;             /* a request that is not as it should be */
static natsStatus dg_status;    /* answer every read with this */
static int srv_max = 1000;      /* messages the server gives in one answer */
static int srv_old;             /* a server before 2.11: no multi_last */
static int rep_behind;          /* answers from a replica that is behind (-1: all) */
static uint64_t rep_seq;        /* ... whose last sequence is this */
static int lose_nth;            /* the nth message of an answer is lost */
static int stop_after = -1;     /* reads time out after N messages */
static const char *srv_error;   /* the status the server answers with */
static void (*between)(void);   /* run before a request that goes on */
static void (*at_read)(void);   /* run before each request */

static struct fmsg *answer_add(const char *status, struct fmsg_log *l, int pending,
	uint64_t last)
{
	struct fmsg *m = calloc(1, sizeof *m), **p = &answer;

	m->status = status;
	if (l) {
		snprintf(m->subject, sizeof m->subject, "$KV.b2b.%s", l->key);
		snprintf(m->seq_s, sizeof m->seq_s, "%llu", (unsigned long long)l->seq);
		m->op = l->op;
		m->val = l->val;
		m->len = l->len;
	}
	if (pending >= 0) {
		snprintf(m->pending, sizeof m->pending, "%d", pending);
		snprintf(m->last, sizeof m->last, "%llu", (unsigned long long)last);
	}
	while (*p)
		p = &(*p)->next;
	*p = m;
	n_msg_live++;
	return m;
}
/* the stream's message i as a replica whose last sequence is upto has it */
static int rep_has(int i, uint64_t upto)
{
	return slog[i].seq <= upto && (!slog[i].gone || slog[i].gone > upto);
}
static natsStatus fake_PublishRequest(natsConnection *nc, const char *subj,
	const char *reply, const void *data, int len)
{
	static const char pfx[] = "\"$KV.b2b.";
	static char pick[sizeof slog / sizeof *slog];
	char *req, key[1200], *p, *o;
	struct fmsg *eob;
	unsigned long long seq = 0;
	uint64_t last = 0, upto = kv_rev;
	int i, last_i, bytes = 0, keys = 0, n = 0, np = 0;

	(void)nc;
	n_req++;
	if (at_read)
		at_read();
	req = strndup(data, len);
	memset(pick, 0, sizeof pick);
	if (rep_behind) {
		upto = rep_seq;
		if (rep_behind > 0)
			rep_behind--;
	}
	p = strchr(req, '[');
	if (strcmp(subj, "$JS.API.DIRECT.GET.KV_b2b") || strcmp(reply, "_INBOX.t") ||
			sscanf(req, "{\"max_bytes\":%d,\"multi_last\":[", &bytes) != 1 ||
			bytes < 1 || !p)
		goto bad;
	do {
		if (strncmp(++p, pfx, sizeof pfx - 1))
			goto bad;
		for (o = key, p += sizeof pfx - 1; *p && *p != '"'; p++) {
			if (*p == '\\')   /* a JSON string */
				p++;
			*o++ = *p;
		}
		*o = '\0';
		if (*p++ != '"' || ++keys > 1024)
			goto bad;
		for (i = 0, last_i = -1; i < nslog; i++)
			if (rep_has(i, upto) && !strcmp(slog[i].key, key))
				last_i = i;
		if (last_i >= 0 && !pick[last_i]) {
			pick[last_i] = 1;
			np++;
		}
	} while (*p == ',');
	if (sscanf(p, "],\"seq\":%llu}", &seq) != 1)
		goto bad;
	if (seq && between) {
		free(req);
		n_req--;
		between();
		between = NULL;   /* and read the stream as it is now */
		return fake_PublishRequest(nc, subj, reply, data, len);
	}
	free(req);
	if (srv_old || srv_error) {
		answer_add(srv_old ? "408" : srv_error, NULL, -1, 0);
		return NATS_OK;
	}
	if (!np) {
		answer_add("404", NULL, -1, 0);
		return NATS_OK;
	}
	/* slog is in sequence order */
	for (i = 0, np--; i < nslog && n < srv_max; i++) {
		if (!pick[i])
			continue;
		if (slog[i].seq >= seq) {
			if (++n != lose_nth)
				answer_add(NULL, &slog[i], np, last);
			last = slog[i].seq;
		}
		if (np > 0)
			np--;
	}
	eob = answer_add("204", NULL, np, last);
	snprintf(eob->upto, sizeof eob->upto, "%llu", (unsigned long long)upto);
	return NATS_OK;
bad:
	free(req);
	req_bad++;
	return NATS_OK;
}
static void fake_MsgDestroy(natsMsg *msg)
{
	if (!msg) return;
	n_msg_live--;
	free(msg);
}
static natsStatus fake_NextMsg(natsMsg **out, natsSubscription *sub, int64_t ms)
{
	(void)sub;
	if (ms <= 0) req_bad++;
	if (dg_status != NATS_OK)
		return dg_status;
	if (!answer || stop_after == 0)
		return NATS_TIMEOUT;
	if (stop_after > 0)
		stop_after--;
	*out = (natsMsg *)answer;
	answer = answer->next;
	return NATS_OK;
}
static natsStatus fake_SubscribeSync(natsSubscription **sub, natsConnection *nc,
	const char *subj)
{
	(void)nc;
	if (strcmp(subj, "_INBOX.t")) req_bad++;
	n_sub_live++;
	*sub = (natsSubscription *)0x1003;
	return NATS_OK;
}
static void fake_SubDestroy(natsSubscription *sub)
{
	struct fmsg *m;
	if (!sub) return;
	n_sub_live--;
	while ((m = answer)) {   /* what nobody read goes with it */
		answer = m->next;
		fake_MsgDestroy((natsMsg *)m);
	}
}
static natsStatus fake_InboxCreate(natsInbox **inbox)
{ n_sub_live++; *inbox = (natsInbox *)"_INBOX.t"; return NATS_OK; }
static void fake_InboxDestroy(natsInbox *inbox) { if (inbox) n_sub_live--; }
static natsConnection *f_pool_get(void) { return (natsConnection *)0x1002; }
static const char *fake_MsgData(const natsMsg *msg)
{ return ((const struct fmsg *)msg)->val; }
static int fake_MsgDataLength(const natsMsg *msg)
{ return ((const struct fmsg *)msg)->len; }
static natsStatus fake_HeaderGet(natsMsg *msg, const char *key, const char **v)
{
	struct fmsg *m = (struct fmsg *)msg;
	const char *r = NULL;

	if (!strcmp(key, "Status"))
		r = m->status;
	else if (!strcmp(key, "KV-Operation"))
		r = m->op == OP_DEL ? "DEL" : m->op == OP_PURGE ? "PURGE" : NULL;
	else if (!strcmp(key, "Nats-Marker-Reason"))
		r = m->op == OP_MARKER_MAXAGE ? "MaxAge" : NULL;
	else if (!strcmp(key, "Nats-Subject"))
		r = m->subject;
	else if (!strcmp(key, "Nats-Sequence"))
		r = m->seq_s;
	else if (!strcmp(key, "Nats-Num-Pending"))
		r = m->pending;
	else if (!strcmp(key, "Nats-Last-Sequence"))
		r = m->last;
	else if (!strcmp(key, "Nats-UpTo-Sequence"))
		r = m->upto;
	if (!r || !*r)
		return NATS_NOT_FOUND;
	*v = r;
	return NATS_OK;
}

/* a key written again, and one more written, while a listing goes on */
static void write_between(void)
{
	fake_PutString(NULL, NULL, "_map.W.f1", "Snew");
	fake_PutString(NULL, NULL, "_map.W.f9", "Smore");
	fake_Delete(NULL, "_map.W.f2");
}


/* the server refuses the refuse_in-th request, and all after it */
static int refuse_in;
static void refuse_nth(void)
{
	if (--refuse_in == 0)
		srv_error = "500";
}
/* the server removes the messages of map X, as their time is over */
static void expire_x(void)
{
	int i;
	for (i = 0; i < nslog; i++)
		if (!strncmp(slog[i].key, "_map.X.", 7))
			slog[i].gone = 1;
	for (i = 0; i < nkv; i++)
		if (!strncmp(kvs[i].key, "_map.X.", 7))
			kvs[i].live = 0;
}
/* the bucket is written to while its keys are listed, change_n times */
static int change_n;
static void change_names(void)
{
	if (change_n > 0) {
		change_n--;
		fake_PutString(NULL, NULL, "call.123", "x");
	}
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

/* what map_foreach gave: the names, the fields, the most pkg in use */
static struct { char names[256]; int n, fields, stop_at; long peak; } fe;
static int on_map(cdb_pair_t *map, void *param)
{
	snprintf(fe.names + strlen(fe.names), sizeof fe.names - strlen(fe.names),
		"%.*s ", map->key.name.len, map->key.name.s);
	fe.fields += field_count(map);
	if (pkg_live > fe.peak)
		fe.peak = pkg_live;
	*(int *)param += 1;
	return ++fe.n == fe.stop_at;
}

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
	nats_dl.kvStore_Purge = fake_Purge;
	nats_dl.jsOptions_Init = fake_OptionsInit;
	nats_dl.js_GetStreamInfo = fake_StreamInfo;
	nats_dl.jsStreamInfo_Destroy = fake_StreamInfo_Destroy;
	nats_api.pool_get = f_pool_get;
	nats_dl.natsConnection_PublishRequest = fake_PublishRequest;
	nats_dl.natsConnection_SubscribeSync = fake_SubscribeSync;
	nats_dl.natsSubscription_NextMsg = fake_NextMsg;
	nats_dl.natsSubscription_Destroy = fake_SubDestroy;
	nats_dl.natsInbox_Create = fake_InboxCreate;
	nats_dl.natsInbox_Destroy = fake_InboxDestroy;
	nats_dl.natsMsg_GetData = fake_MsgData;
	nats_dl.natsMsg_GetDataLength = fake_MsgDataLength;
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
	ASSERT(n_consumer_listings == 0 && n_req > 0,
		"every map_get / map_remove above listed with direct gets only");
	ASSERT(n_get == 0, "and no key was read on its own");
	ASSERT(req_bad == 0,
		"each request on stream KV_b2b, multi_last of keys under $KV.b2b.");
	ASSERT(n_msg_live == 0 && n_sub_live == 0 && n_info_live == 0,
		"every message, subscription and inbox of a listing is destroyed");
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
		int before = n_req;
		allow_direct = 0;
		k.s = "T"; k.len = 1;
		rc = nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "T", 1);
		ASSERT(rc == 0 && n_req == before && m && field_count(m) == 1 &&
			find_field(m, "z"),
			"a stream without direct gets is read key by key");
		cdb_free_rows(&res);
		allow_direct = 1;
	}
	{
		const char *pw[] = { "s:f1=1", "s:f2=2", "s:f3=3", "s:f4=4", "s:f5=5" };
		int before;
		set("W", 1, NULL, 5, pw);
		k.s = "W"; k.len = 1;
		for (srv_old = 0; srv_old < 2; srv_old++) {
			srv_max = 2;
			before = n_req;
			rc = nats_cache_map_get(con, &k, &res);
			m = find_map(&res, "W", 1);
			ASSERT(rc == 0 && m && field_count(m) == 5 &&
				is_str(find_field(m, "f1"), "1", 1) &&
				is_str(find_field(m, "f5"), "5", 1),
				srv_old ? "a server that knows no multi_last: key by key" :
				"a listing of more than one answer");
			ASSERT(n_req - before == (srv_old ? 1 : 3),
				"... in the requests it takes");
			cdb_free_rows(&res);
		}
		srv_old = 0;
		between = write_between;
		rc = nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "W", 1);
		ASSERT(rc == 0 && m && is_str(find_field(m, "f1"), "new", 3) &&
			!find_field(m, "f2") && is_str(find_field(m, "f3"), "3", 1) &&
			is_str(find_field(m, "f5"), "5", 1),
			"written during the listing: the new value, no deleted key");
		cdb_free_rows(&res);
		srv_max = 1000;
		del("W", NULL);
	}
	{
		const char *pe[] = { "s:p=1", "s:q=2", "s:r=3" };
		set("E", 1, NULL, 3, pe);
		k.s = "E"; k.len = 1;
		stop_after = 1;   /* one message, then a timeout */
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == -1 && res.count == 0,
			"a listing that fails half way fails the map_get");
		cdb_free_rows(&res);
		stop_after = 1;
		ASSERT(del("E", NULL) == -1 && kv_find("_map.E.p")->live,
			"... and the map_remove, before deleting anything");
		stop_after = -1;
		for (lose_nth = 1; lose_nth <= 3; lose_nth++) {
			rc = nats_cache_map_get(con, &k, &res);
			ASSERT(rc == -1 && res.count == 0,
				"a message lost on its way (first, middle, last) fails the listing");
			cdb_free_rows(&res);
		}
		lose_nth = 0;
		srv_error = "500";
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == -1 && res.count == 0,
			"a request the server refuses fails the listing");
		cdb_free_rows(&res);
		srv_error = NULL;
		names_fail = 1;
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == -1 && res.count == 0,
			"a leader that does not answer fails the listing");
		cdb_free_rows(&res);
		names_fail = 0;
		{
			/* a value larger than the private memory */
			int len = 1 << 28;
			char *huge = calloc(1, len);
			huge[0] = 'S';
			fake_Put(NULL, NULL, "_map.E.zz", huge, len);
			free(huge);
			rc = nats_cache_map_get(con, &k, &res);
			ASSERT(rc == -1 && res.count == 0,
				"a field that does not fit in memory fails the map_get");
			cdb_free_rows(&res);
		}
		ASSERT(n_msg_live == 0 && n_sub_live == 0 && n_info_live == 0,
			"nothing left undestroyed by a failed listing");
		ASSERT(del("E", NULL) == 0 && del("T", NULL) == 0 && del("H", NULL) == 0,
			"remove the listing maps");
	}
	{
		/* a direct get may come from a replica that is behind */
		const char *p1[] = { "s:a=1", "s:b=2" }, *p2[] = { "s:b=3", "s:c=4" };
		const char *p3[] = { "s:x=1" };
		str pre = { "L", 1 };
		int calls = 0, before, dels;

		cn_ut_map_limits(100000, 1000, 0);
		rep_seq = kv_rev;
		set("L1", 2, NULL, 2, p1);
		k.s = "L1"; k.len = 2;
		rep_behind = 2;
		before = n_req;
		rc = nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "L1", 2);
		ASSERT(rc == 0 && n_req == before + 3 && m && field_count(m) == 2,
			"a replica that has nothing of the map yet is asked again");
		cdb_free_rows(&res);

		rep_seq = kv_rev;
		set("L1", 2, NULL, 2, p2);
		fake_Delete(NULL, "_map.L1.a");
		rep_behind = 2;
		before = n_req;
		rc = nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "L1", 2);
		ASSERT(rc == 0 && n_req == before + 3 && m && field_count(m) == 2 &&
			is_str(find_field(m, "b"), "3", 1) &&
			is_str(find_field(m, "c"), "4", 1),
			"a replica that has an older map is asked again, its answer dropped");
		cdb_free_rows(&res);

		rep_behind = -1;
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == -1 && res.count == 0,
			"replicas that stay behind fail the map_get");
		cdb_free_rows(&res);
		memset(&fe, 0, sizeof fe);
		ASSERT(nats_cache_map_foreach(con, &pre, on_map, &calls) == -1 &&
			fe.n == 0, "... and the map_foreach, without a map");
		dels = nslog;
		ASSERT(del("L1", NULL) == -1 && nslog == dels,
			"... and the map_remove, without deleting anything");
		rep_behind = 0;
		dg_status = NATS_NO_RESPONDERS;
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == -1 && res.count == 0,
			"no replica ready to answer fails the map_get");
		cdb_free_rows(&res);
		dg_status = NATS_OK;

		set("X", 1, NULL, 1, p3);
		at_read = expire_x;
		k.s = "X"; k.len = 1;
		rc = nats_cache_map_get(con, &k, &res);
		ASSERT(rc == 0 && res.count == 0,
			"keys that expire after they were listed are no lag");
		cdb_free_rows(&res);
		at_read = NULL;

		/* more keys than one answer holds: listed again until nothing
		 * changed in between */
		cn_ut_map_limits(1, 1000, 0);
		k.s = "L1"; k.len = 2;
		at_names = change_names;
		change_n = 2;
		before = n_names;
		rc = nats_cache_map_get(con, &k, &res);
		m = find_map(&res, "L1", 2);
		ASSERT(rc == 0 && n_names == before + 3 && m && field_count(m) == 2,
			"a list of keys in pages counts once it holds still");
		cdb_free_rows(&res);
		change_n = 0;
		before = n_names;
		memset(&fe, 0, sizeof fe);
		ASSERT(nats_cache_map_foreach(con, &pre, on_map, &calls) == 0 &&
			fe.n == 1 && n_names == before + 1,
			"... and the keys of a whole bucket that holds still are "
			"listed once");
		at_names = NULL;
		cn_ut_map_limits(100000, 1000, 100 * 1000);
		ASSERT(del("L1", NULL) == 0 && n_msg_live == 0 && n_sub_live == 0 &&
			n_info_live == 0, "nothing left of the replicas that are behind");
	}
	{
		/* a marker expires where the bucket takes per-message TTLs */
		const char *pm[] = { "s:a=1", "s:b=2" };
		int info = n_stream_info, dels = n_delete;
		set("M", 1, NULL, 2, pm);
		ASSERT(del("M", NULL) == 0 && n_delete == dels + 2 &&
			n_purge_ttl == 0 && n_stream_info == info,
			"no per-message TTL: plain deletes, the stream not asked again");
		set("M", 1, "GM", 2, pm);
		stream_msg_ttl = 1;
		ncon.msg_ttl = 0;   /* as after a refresh of the KV handle */
		dels = n_delete;
		ASSERT(del(NULL, "GM") == 0 && n_delete == dels && n_purge_ttl == 3,
			"per-message TTL: each key and the membership purged with a TTL");
		k.s = "M"; k.len = 1;
		nats_cache_map_get(con, &k, &res);
		ASSERT(res.count == 0, "... and the map is gone");
		cdb_free_rows(&res);
		ASSERT(n_stream_info == info + 1, "the stream asked once again");
		stream_msg_ttl = 0;
		ncon.msg_ttl = 0;
	}
	{
		const char *pf[] = { "s:a=1", "s:b=2" };
		cdb_dict_t d;
		cdb_pair_t *p;
		str pre = { "p$", 2 }, kk;
		int calls = 0, i;
		char name[4];

		/* four maps of 10000 bytes, one of another prefix, one deleted */
		for (i = 1; i <= 4; i++) {
			snprintf(name, sizeof name, "p$%d", i);
			kk.s = name; kk.len = 3;
			p = cn_ut_mk_pair("blob", 4, NULL, 0);
			p->val.type = CDB_STR;
			p->val.val.st.s = big;
			p->val.val.st.len = sizeof big;
			INIT_LIST_HEAD(&d);
			list_add_tail(&p->list, &d);
			nats_cache_map_set(con, &kk, NULL, &d);
			free_pairs(&d);
			set(name, 3, NULL, 2, pf);
		}
		set("q$1", 3, NULL, 2, pf);
		set("p$", 2, NULL, 2, pf);
		set("p$5", 3, NULL, 2, pf);
		del("p$5", NULL);

		for (i = 0; i < 2; i++) {
			memset(&fe, 0, sizeof fe);
			calls = 0;
			allow_direct = !i;
			rc = nats_cache_map_foreach(con, &pre, on_map, &calls);
			ASSERT(rc == 0 && calls == 4 && fe.fields == 12 &&
				!strcmp(fe.names, "p$1 p$2 p$3 p$4 "),
				i ? "map_foreach key by key: the same maps" :
				"map_foreach: each live map of the prefix once, whole");
			if (i == 0)
				/* and the request, of up to 256 KB */
				ASSERT(fe.peak - base < 256 * 1024 + 2 * (long)sizeof big,
					"... with one map in memory at a time");
		}
		allow_direct = 1;
		memset(&fe, 0, sizeof fe);
		fe.stop_at = 2;
		ASSERT(nats_cache_map_foreach(con, &pre, on_map, &calls) == -1 &&
			fe.n == 2, "map_foreach: the function stops it");
		memset(&fe, 0, sizeof fe);
		srv_error = "500";
		ASSERT(nats_cache_map_foreach(con, &pre, on_map, &calls) == -1 &&
			fe.n == 0, "map_foreach: a refused request fails it");
		srv_error = NULL;
		{
			/* two keys a request: it breaks off after a map was read */
			int dels = n_delete, purges = n_purge_ttl, seq = nslog;
			memset(&fe, 0, sizeof fe);
			cn_ut_map_limits(100000, 2, 0);
			at_read = refuse_nth;
			refuse_in = 4;   /* each map has three fields */
			rc = nats_cache_map_foreach(con, &pre, on_map, &calls);
			at_read = NULL;
			srv_error = NULL;
			cn_ut_map_limits(100000, 1000, 100 * 1000);
			ASSERT(rc == -1 && fe.n >= 1 && fe.n < 4,
				"map_foreach: a reading that breaks off in the middle fails it");
			ASSERT(n_delete == dels && n_purge_ttl == purges && nslog == seq,
				"... and nothing is written or deleted");
		}
		memset(&fe, 0, sizeof fe);
		broker_up = 0;
		ASSERT(nats_cache_map_foreach(con, &pre, on_map, &calls) == -1 &&
			fe.n == 0, "map_foreach: broker down fails it");
		broker_up = 1;
		for (i = 1; i <= 4; i++) {
			snprintf(name, sizeof name, "p$%d", i);
			del(name, NULL);
		}
		del("p$", NULL);
		del("q$1", NULL);
		ASSERT(n_msg_live == 0 && n_sub_live == 0 && n_info_live == 0,
			"map_foreach: nothing left undestroyed");
	}
	ASSERT(pkg_live == base, "listing: pkg balance back to its start");
	ASSERT(live_keys() == 2, "listing: only the two foreign keys remain");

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
	cn_ut_fake_end();
}
