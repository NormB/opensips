/*
 * vcon module: the rules for a reported media file (README sections 5.2 and
 * 5.4), whichever way the report arrives (HTTP notice, MI or RPC).  Only
 * records the file against the call; the writer process reads and hashes.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "vcon_glue.h"
#include "../core/vcon_name.h"
#include "../core/vcon_uuid.h"
#include "vcon_state.h"
#include "vcon_report.h"

int vcon_media_report(const char *uuid, const char *name, size_t name_len,
		unsigned long long start_ms, const char *tag, size_t tag_len)
{
	struct vcon_ctx *ctx;
	vcon_media_name mn;
	int i, rc = VCON_REPORT_IGNORED;

	if (!vcon_uuid_valid(uuid, strlen(uuid)))
		return VCON_REPORT_IGNORED;
	vcon_lock();
	ctx = vcon_ctx_find(uuid);
	/* an unanswered call (READY) takes no media.  A WRITING call does: the
	 * writer is re-checking it, works only on the files it had when it took
	 * the call, and sees this one at its next check; the recorder does not
	 * retry a notice that was answered 200 */
	if (!ctx || ctx->state == VCON_READY || (ctx->flags & VCON_F_NO_MEDIA))
		goto out;
	if (vcon_name_parse(ctx->uuid, name, name_len, &mn) < 0)
		goto out;
	/* mixed calls take the mix file, per-stream calls the SSRC files */
	if (!!mn.mixed == !!(ctx->flags & VCON_F_SINGLE))
		goto out;
	for (i = 0; i < ctx->nfiles; i++)
		if (strlen(ctx->files[i].name) == name_len
				&& !memcmp(ctx->files[i].name, name, name_len)) {
			rc = VCON_REPORT_ACCEPTED;   /* a retried notice: same file */
			goto out;
		}
	if (name_len >= sizeof ctx->files[0].name)
		goto out;
	if (ctx->nfiles >= VCON_MAX_FILES) {
		/* the vCon cannot hold them all: it will say the media is
		 * incomplete rather than present part of it as the whole */
		ctx->flags |= VCON_F_OVERFLOW;
		goto out;
	}
	memcpy(ctx->files[ctx->nfiles].name, name, name_len);
	ctx->files[ctx->nfiles].name[name_len] = '\0';
	if (tag && tag_len && tag_len < sizeof ctx->files[0].tag) {
		memcpy(ctx->files[ctx->nfiles].tag, tag, tag_len);
		ctx->files[ctx->nfiles].tag[tag_len] = '\0';
	}
	ctx->files[ctx->nfiles].start_ms = start_ms;
	ctx->files[ctx->nfiles].seen_size = -1;
	ctx->nfiles++;
	ctx->last_notice_ms = vcon_now_ms();
	ctx->retry_at_ms = 0;
	rc = VCON_REPORT_ACCEPTED;
out:
	vcon_unlock();
	vcon_stat_add(rc == VCON_REPORT_ACCEPTED ? VCON_ST_NOTIFY_ACCEPTED : VCON_ST_NOTIFY_IGNORED, 1);
	return rc;
}

/* "1797519603.900000" (seconds, as rtpengine writes them) -> ms; 0 if bad */
unsigned long long vcon_parse_epoch(const char *s)
{
	char *end;
	double d;

	if (!s || !*s)
		return 0;
	d = strtod(s, &end);
	if (*end || d <= 0 || d > 1e11)
		return 0;
	return (unsigned long long)(d * 1000.0 + 0.5);
}

/* constant time: the comparison does not reveal how much of a guess matched */
int vcon_token_ok(const str *token, const char *got)
{
	size_t i, glen;
	unsigned char diff;

	if (!got)
		return 0;
	glen = strlen(got);
	diff = glen != (size_t)token->len;
	for (i = 0; i < (size_t)token->len; i++)
		diff |= (unsigned char)(token->s[i] ^ (i < glen ? got[i] : 0));
	return diff == 0;
}
