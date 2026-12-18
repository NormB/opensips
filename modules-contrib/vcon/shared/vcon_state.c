/*
 * vcon module: per-call state in shared memory.  See vcon_state.h.
 */
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "vcon_glue.h"
#include "vcon_state.h"

struct vcon_shared {
	gen_lock_t lock;
	vcon_uuid_seq seq;
	vcon_uuid_host host;
	int max;
	int used;
	struct vcon_ctx *slot[];
};

static struct vcon_shared *sh;

unsigned long long vcon_now_ms(void)
{
	struct timeval tv;

	gettimeofday(&tv, NULL);
	return (unsigned long long)tv.tv_sec * 1000ULL + (unsigned long long)tv.tv_usec / 1000ULL;
}

int vcon_state_init(int max_calls, const str *uuid_domain)
{
	sh = shm_malloc(sizeof *sh + (size_t)max_calls * sizeof sh->slot[0]);
	if (!sh) {
		LM_ERR("no shared memory for %d calls\n", max_calls);
		return -1;
	}
	memset(sh, 0, sizeof *sh + (size_t)max_calls * sizeof sh->slot[0]);
	if (!lock_init(&sh->lock)) {
		LM_ERR("cannot init the call table lock\n");
		return -1;
	}
	if (vcon_uuid_host_init(&sh->host, uuid_domain->s, (size_t)uuid_domain->len) < 0) {
		LM_ERR("uuid_domain must be a non-empty host name\n");
		return -1;
	}
	vcon_uuid_seq_init(&sh->seq);
	sh->max = max_calls;
	return 0;
}

void vcon_state_destroy(void)
{
	int i;

	if (!sh)
		return;
	for (i = 0; i < sh->max; i++)
		if (sh->slot[i])
			vcon_ctx_free(sh->slot[i]);
	shm_free(sh);
	sh = NULL;
}

void vcon_lock(void)
{
	lock_get(&sh->lock);
}

void vcon_unlock(void)
{
	lock_release(&sh->lock);
}

struct vcon_ctx *vcon_ctx_new(void)
{
	struct vcon_ctx *ctx;
	unsigned long long ms;
	unsigned seq;
	int i;

	ctx = shm_malloc(sizeof *ctx);
	if (!ctx)
		return NULL;
	memset(ctx, 0, sizeof *ctx);

	lock_get(&sh->lock);
	if (sh->used >= sh->max) {
		lock_release(&sh->lock);
		shm_free(ctx);
		return NULL;
	}
	for (i = 0; i < sh->max && sh->slot[i]; i++)
		;
	/* README 7.1: Method 1 counter under the lock, random 12-bit seed */
	vcon_uuid_next(&sh->seq, vcon_now_ms(), (unsigned)random() & 0xfff, &ms, &seq);
	vcon_uuid_format(&sh->host, ms, seq, ctx->uuid);
	sh->slot[i] = ctx;
	sh->used++;
	lock_release(&sh->lock);
	return ctx;
}

struct vcon_ctx *vcon_ctx_restore(const char *uuid)
{
	struct vcon_ctx *ctx;
	int i;

	ctx = shm_malloc(sizeof *ctx);
	if (!ctx)
		return NULL;
	memset(ctx, 0, sizeof *ctx);
	lock_get(&sh->lock);
	if (sh->used >= sh->max || vcon_ctx_find(uuid)) {
		lock_release(&sh->lock);
		shm_free(ctx);
		return NULL;
	}
	for (i = 0; i < sh->max && sh->slot[i]; i++)
		;
	memcpy(ctx->uuid, uuid, VCON_UUID_LEN);
	ctx->uuid[VCON_UUID_LEN] = '\0';
	sh->slot[i] = ctx;
	sh->used++;
	lock_release(&sh->lock);
	return ctx;
}

struct vcon_ctx *vcon_ctx_find(const char *uuid)
{
	int i;

	for (i = 0; i < sh->max; i++)
		if (sh->slot[i] && !memcmp(sh->slot[i]->uuid, uuid, VCON_UUID_LEN))
			return sh->slot[i];
	return NULL;
}

void vcon_ctx_free(struct vcon_ctx *ctx)
{
	int i;

	for (i = 0; i < sh->max; i++)
		if (sh->slot[i] == ctx) {
			sh->slot[i] = NULL;
			sh->used--;
			break;
		}
	if (ctx->buf)
		shm_free(ctx->buf);
	if (ctx->tag_buf)
		shm_free(ctx->tag_buf);
	shm_free(ctx);
}

void vcon_ctx_foreach(int (*f)(struct vcon_ctx *ctx, void *arg), void *arg)
{
	int i;

	for (i = 0; i < sh->max; i++)
		if (sh->slot[i] && f(sh->slot[i], arg))
			break;
}

int vcon_ctx_count(enum vcon_state st)
{
	int i, n = 0;

	if (!sh)
		return 0;
	vcon_lock();
	for (i = 0; i < sh->max; i++)
		if (sh->slot[i] && sh->slot[i]->state == st)
			n++;
	vcon_unlock();
	return n;
}

int vcon_ctx_set_strings(struct vcon_ctx *ctx, const str *v[7])
{
	str *dst[7] = { &ctx->caller_uri, &ctx->caller_name, &ctx->callee_uri,
		&ctx->callee_name, &ctx->session_id, &ctx->call_id, &ctx->from_tag };
	size_t total = 0;
	char *p;
	int i;

	for (i = 0; i < 7; i++)
		total += v[i] && v[i]->len > 0 ? (size_t)v[i]->len : 0;
	ctx->buf = shm_malloc(total ? total : 1);
	if (!ctx->buf)
		return -1;
	p = ctx->buf;
	for (i = 0; i < 7; i++) {
		if (v[i] && v[i]->len > 0) {
			memcpy(p, v[i]->s, (size_t)v[i]->len);
			dst[i]->s = p;
			dst[i]->len = v[i]->len;
			p += v[i]->len;
		} else {
			dst[i]->s = NULL;
			dst[i]->len = 0;
		}
	}
	return 0;
}

int vcon_ctx_set_to_tag(struct vcon_ctx *ctx, const str *tag)
{
	char *s;

	if (!tag || tag->len <= 0)
		return 0;
	s = shm_malloc((size_t)tag->len);
	if (!s)
		return -1;
	memcpy(s, tag->s, (size_t)tag->len);
	if (ctx->tag_buf)
		shm_free(ctx->tag_buf);
	ctx->tag_buf = s;
	ctx->to_tag.s = s;
	ctx->to_tag.len = tag->len;
	return 0;
}

/* ---- dialog events (README section 11) ------------------------------- */

void vcon_call_answered(struct vcon_ctx *ctx, unsigned long long now, const str *to_tag)
{
	if (ctx->answer_ms)
		return;
	/* a 2xx after the failure was reported (the dialog module allows it):
	 * the call was answered after all, as long as the vCon is not yet
	 * being written */
	if (ctx->state == VCON_READY && ctx->end_ms) {
		ctx->state = VCON_ACTIVE;
		ctx->end_ms = 0;
		ctx->final_code = 0;
	}
	if (ctx->state != VCON_ACTIVE)
		return;
	ctx->answer_ms = now;
	if (to_tag && vcon_ctx_set_to_tag(ctx, to_tag) < 0)
		LM_WARN("vCon %s: no memory for the to-tag\n", ctx->uuid);
}

void vcon_call_failed(struct vcon_ctx *ctx, unsigned long long now, int code)
{
	if (ctx->state != VCON_ACTIVE || ctx->answer_ms)
		return;
	ctx->final_code = code;
	ctx->end_ms = now;
	ctx->state = VCON_READY;
}

void vcon_call_ended(struct vcon_ctx *ctx, unsigned long long now, int media_wait)
{
	if (ctx->state != VCON_ACTIVE)
		return;
	ctx->end_ms = now;
	if (ctx->answer_ms && !(ctx->flags & VCON_F_NO_MEDIA)) {
		ctx->state = VCON_WAITING;
		ctx->deadline_ms = now + (unsigned long long)media_wait * 1000ULL;
	} else {
		ctx->state = VCON_READY;
	}
}

void vcon_call_gone(struct vcon_ctx *ctx, unsigned long long now, int media_wait)
{
	if (ctx->state != VCON_ACTIVE)
		return;
	if (ctx->answer_ms)
		vcon_call_ended(ctx, now, media_wait);
	else
		vcon_call_failed(ctx, now, 0);
}
