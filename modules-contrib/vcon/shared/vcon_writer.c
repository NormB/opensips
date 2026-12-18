/*
 * vcon module: the writer process (README sections 3, 6, 8 and 11).
 *
 * The only process that reads media or writes files.  Every 100 ms it walks
 * the call table under the lock, takes the calls that are ready (or whose
 * wait has run out), and writes each one outside the lock.
 *
 * The write itself returns one of: */
#define W_DONE     0   /* written, or given up on: free the call */
#define W_RECHECK  1   /* a media file failed its completeness check */
#define W_SETTLE   2   /* an MP3 seen for the first time: check again */
#define W_IO       3   /* the vCon could not be written: keep the call */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "vcon_glue.h"
#include "../core/vcon_build.h"
#include "../core/vcon_media.h"
#include "vcon_state.h"
#include "vcon_writer.h"
#include "vcon_journal.h"

static void *w_realloc(void *p, size_t n) { return realloc(p, n); }
static void w_free(void *p) { free(p); }

/* "<stem>.<fmt>" has a sibling "<stem>-1.<fmt>": rtpengine-recording found
 * its target taken and wrote a second file (README section 5.1) */
static int restarted(const char *name)
{
	char p[1024];
	const char *dot = strrchr(name, '.');
	struct stat st;

	if (!dot || snprintf(p, sizeof p, "%.*s/%.*s-1%s", vcon_media_dir.len, vcon_media_dir.s,
			(int)(dot - name), name, dot) >= (int)sizeof p)
		return 0;
	return lstat(p, &st) == 0;
}

static vcon_str vs(const str *s)
{
	vcon_str v = { s->s, s->s ? (size_t)s->len : 0 };
	return v;
}

/*
 * Prepare one media file for the vCon: open it safely, check that it is
 * complete, hash it.  Returns VCON_MEDIA_OK, or another VCON_MEDIA_* code
 * with *why set to a reason for the "missing" note.
 */
#define VCON_SETTLE_FIRST 1   /* first look at an MP3: not a failed check */
#define VCON_SETTLE_GREW  2

static int prepare_file(struct vcon_ctx *ctx, struct vcon_file *f, vcon_rec *r,
		char *url, size_t urlsz, const char **why, int *settling)
{
	vcon_media_name mn;
	vcon_wav_info wi;
	struct stat st;
	int fd = -1, rc;

	memset(r, 0, sizeof *r);
	r->fd = -1;
	r->duration_ms = -1;
	if (vcon_name_parse(ctx->uuid, f->name, strlen(f->name), &mn) < 0) {
		*why = "media file name is not the one requested";
		return VCON_MEDIA_BAD;
	}
	if (restarted(f->name)) {
		*why = "recording restarted mid-call";
		return VCON_MEDIA_BAD;
	}
	rc = vcon_media_open(vcon_media_dir.s, f->name, &fd);
	if (rc != VCON_MEDIA_OK) {
		*why = rc == VCON_MEDIA_ABSENT ? "media file absent"
			: "media file is not a regular file";
		return rc;
	}
	if (mn.fmt == VCON_FMT_WAV) {
		rc = vcon_wav_check(fd, &wi);
		if (rc != VCON_MEDIA_OK) {
			close(fd);
			*why = rc == VCON_MEDIA_INCOMPLETE ? "media file incomplete"
				: "media file is not a valid WAV";
			return rc;
		}
		r->channels = wi.channels;
		r->duration_ms = (long long)wi.duration_ms;
	}
	if (fstat(fd, &st) < 0) {
		close(fd);
		*why = "media file unreadable";
		return VCON_MEDIA_BAD;
	}
	if (mn.fmt == VCON_FMT_MP3 && f->seen_size != (long long)st.st_size) {
		/* README 3: an MP3 has no length field; it is complete once its
		 * size holds from one check to the next, a second apart */
		*settling |= f->seen_size < 0 ? VCON_SETTLE_FIRST : VCON_SETTLE_GREW;
		f->seen_size = (long long)st.st_size;
		close(fd);
		*why = "media file incomplete";
		return VCON_MEDIA_INCOMPLETE;
	}
	if (vcon_hash_fd(fd, r->hash) < 0) {
		close(fd);
		*why = "media file unreadable";
		return VCON_MEDIA_BAD;
	}
	{
		/* the hash covers the file to its end: it must still be the size
		 * checked above, or the hash, the size and an inline body would
		 * describe different bytes */
		struct stat st2;

		if (fstat(fd, &st2) < 0 || st2.st_size != st.st_size) {
			close(fd);
			*why = "media file incomplete";
			return VCON_MEDIA_INCOMPLETE;
		}
	}
	r->mixed = mn.mixed;
	memcpy(r->type, mn.type, sizeof r->type);
	r->fmt = mn.fmt;
	r->filename.s = f->name;
	r->filename.len = strlen(f->name);
	r->start_ms = f->start_ms;
	r->party = -1;
	if (!mn.mixed && f->tag[0]) {
		size_t tl = strlen(f->tag);
		if (ctx->from_tag.len == (int)tl && !memcmp(ctx->from_tag.s, f->tag, tl))
			r->party = 0;
		else if (ctx->to_tag.len == (int)tl && !memcmp(ctx->to_tag.s, f->tag, tl))
			r->party = 1;
	}
	if ((ctx->flags & VCON_F_INLINE) || !vcon_media_url_base.len) {
		if ((unsigned long long)st.st_size > (unsigned long long)vcon_inline_max_bytes) {
			close(fd);
			*why = "media file over inline_max_bytes";
			return VCON_MEDIA_BAD;
		}
		r->fd = fd;
		r->size = (unsigned long long)st.st_size;
	} else {
		close(fd);
		if (snprintf(url, urlsz, "%.*s%s", vcon_media_url_base.len, vcon_media_url_base.s,
				f->name) >= (int)urlsz) {
			*why = "media URL too long";
			return VCON_MEDIA_BAD;
		}
		r->url = url;
	}
	return VCON_MEDIA_OK;
}

/*
 * Build and write one call; returns a W_* code.  Runs without the lock: the
 * context is in state VCON_WRITING, which no dialog event changes.  Media
 * reports may still append files past nf, the count when the call was
 * taken; this pass reads only the first nf.
 */
static int write_call(struct vcon_ctx *ctx, const char *missing, int force, int nf)
{
	vcon_call c;
	vcon_rec recs[VCON_MAX_FILES];
	char urls[VCON_MAX_FILES][512];
	char tmp[1024], dst[1024];
	const char *why = missing, *status;
	vcon_buf b;
	int i, fd, n = 0, ret;

	memset(&c, 0, sizeof c);
	memcpy(c.uuid, ctx->uuid, sizeof c.uuid);
	c.caller_uri = vs(&ctx->caller_uri);
	c.caller_name = vs(&ctx->caller_name);
	c.callee_uri = vs(&ctx->callee_uri);
	c.callee_name = vs(&ctx->callee_name);
	c.server_id = vs(&vcon_server_id);
	c.invite_ms = ctx->invite_ms;
	c.answer_ms = ctx->answer_ms;
	c.end_ms = ctx->end_ms;
	c.final_code = ctx->final_code;
	c.canceled = ctx->final_code == 487;
	c.session_id_hdr = vs(&ctx->session_id);
	c.call_id = vs(&ctx->call_id);
	c.from_tag = vs(&ctx->from_tag);
	c.to_tag = vs(&ctx->to_tag);
	c.no_media = !!(ctx->flags & VCON_F_NO_MEDIA);

	if (c.answer_ms && !c.no_media && !why && (ctx->flags & VCON_F_OVERFLOW))
		why = "more media files than a vCon keeps";
	if (c.answer_ms && !c.no_media && !why) {
		int incomplete = 0, settling = 0;
		for (i = 0; i < nf; i++) {
			const char *fwhy = NULL;
			int rc = prepare_file(ctx, &ctx->files[i], &recs[n], urls[n], sizeof urls[n],
				&fwhy, &settling);
			if (rc == VCON_MEDIA_OK)
				n++;
			else {
				if (rc == VCON_MEDIA_INCOMPLETE || rc == VCON_MEDIA_ABSENT)
					incomplete = 1;
				if (!why)
					why = fwhy;
			}
		}
		/* README 3: a notice is not proof the file is complete; re-check
		 * before giving up on it */
		if (incomplete && !force && (settling == VCON_SETTLE_FIRST
				|| ctx->retries < vcon_complete_retries)) {
			for (i = 0; i < n; i++)
				if (recs[i].fd >= 0)
					close(recs[i].fd);
			/* only a real failed check uses up complete_retries */
			return settling == VCON_SETTLE_FIRST ? W_SETTLE : W_RECHECK;
		}
		/* any file that failed makes the media "missing": a vCon never
		 * presents part of the recording as the whole of it */
		if (why || !n) {
			if (!why)
				why = "no media file was reported";
			for (i = 0; i < n; i++)
				if (recs[i].fd >= 0)
					close(recs[i].fd);
			n = 0;
		}
		c.recs = recs;
		c.nrecs = (unsigned)n;
	}
	c.missing_reason = c.answer_ms && !c.no_media ? why : NULL;
	c.created_ms = vcon_now_ms();

	/* any failure from here on keeps the call (and its journal) and tries
	 * again later: a full or failing spool must not lose vCons */
	ret = W_IO;
	if (snprintf(tmp, sizeof tmp, "%.*s/.tmp/%s", vcon_spool_dir.len, vcon_spool_dir.s,
				ctx->uuid) >= (int)sizeof tmp
			|| snprintf(dst, sizeof dst, "%.*s/%s.vcon", vcon_spool_dir.len,
				vcon_spool_dir.s, ctx->uuid) >= (int)sizeof dst) {
		LM_ERR("spool_dir too long for %s\n", ctx->uuid);
		goto out;
	}
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0640);
	if (fd < 0) {
		LM_ERR("cannot create %s: %s\n", tmp, strerror(errno));
		goto out;
	}
	vcon_buf_init(&b, w_realloc, w_free);
	vcon_buf_set_fd(&b, fd);
	if (vcon_build(&b, &c) < 0 || vcon_buf_flush(&b) < 0 || fsync(fd) < 0) {
		LM_ERR("cannot write the vCon %s\n", ctx->uuid);
		vcon_buf_free(&b);
		close(fd);
		unlink(tmp);
		goto out;
	}
	vcon_buf_free(&b);
	if (close(fd) < 0 || rename(tmp, dst) < 0) {
		LM_ERR("cannot publish %s: %s\n", dst, strerror(errno));
		unlink(tmp);
		goto out;
	}

	ret = W_DONE;
	/* drop the journal before telling anyone: a restart after the event
	 * must not write the call again */
	vcon_journal_remove(&vcon_spool_dir, ctx->uuid);
	vcon_stat_add(VCON_ST_WRITTEN, 1);
	if (c.fields_dropped)
		vcon_stat_add(VCON_ST_FIELDS_DROPPED, (long)c.fields_dropped);
	if (c.no_media || !c.answer_ms)
		status = c.no_media && c.answer_ms ? "not_recorded" : "none";
	else if (c.missing_reason) {
		status = "missing";
		vcon_stat_add(VCON_ST_MEDIA_MISSING, 1);
		LM_NOTICE("vCon %s written without media: %s\n", ctx->uuid, c.missing_reason);
	} else {
		status = "ok";
		vcon_stat_add(VCON_ST_MEDIA_OK, 1);
	}
	vcon_raise_ready(ctx->uuid, dst, &ctx->call_id, status);
out:
	for (i = 0; i < n; i++)
		if (recs[i].fd >= 0)
			close(recs[i].fd);
	return ret;
}

/* Pick the next call to write (lock held). */
struct pick {
	unsigned long long now;
	struct vcon_ctx *ctx;
	const char *missing;
	int force;               /* the wait is over: no more re-checks */
	enum vcon_state from;    /* where to put it back if it is not done */
	int nfiles;              /* files known when it was taken */
};

static int pick_one(struct vcon_ctx *ctx, void *arg)
{
	struct pick *p = arg;

	if (ctx->state != VCON_READY && ctx->state != VCON_WAITING)
		return 0;
	/* a re-check or a failed write waits its turn */
	if (p->now < ctx->retry_at_ms)
		return 0;
	if (ctx->state == VCON_READY) {
		p->ctx = ctx;
		return 1;
	}
	if (ctx->deadline_ms && p->now >= ctx->deadline_ms) {
		p->ctx = ctx;
		p->force = 1;
		if (!ctx->nfiles)
			p->missing = "media did not arrive within media_wait";
		return 1;
	}
	if (!ctx->nfiles)
		return 0;
	if (ctx->flags & VCON_F_SINGLE) {
		/* README 5.3: rtpengine does not say how many streams there are;
		 * complete after single_settle seconds without a new notice */
		unsigned long long quiet = (unsigned long long)vcon_single_settle * 1000ULL;
		if (p->now < ctx->last_notice_ms + quiet || p->now < ctx->end_ms + quiet)
			return 0;
	}
	p->ctx = ctx;
	return 1;
}

struct jpick {
	unsigned long long now;
	struct vcon_ctx *ctx;
};

static int pick_journal(struct vcon_ctx *ctx, void *arg)
{
	struct jpick *j = arg;

	/* calls waiting for media, and calls whose vCon could not be written */
	if ((ctx->state == VCON_WAITING || (ctx->state == VCON_READY && ctx->io_failures))
			&& ctx->journal_gen != (unsigned int)ctx->nfiles + 1
			&& j->now >= ctx->journal_retry_ms) {
		j->ctx = ctx;
		return 1;
	}
	return 0;
}

/*
 * README 11: journal every call waiting for media, and again whenever a
 * notice adds a file, so a restart before the vCon is written loses nothing.
 * The snapshot is taken under the lock; the file is written outside it.
 */
void vcon_writer_journal(void)
{
	struct jpick j;
	struct vcon_ctx *ctx;
	char uuid[VCON_UUID_LEN + 1], *buf;
	unsigned int gen = 0;
	size_t len;
	int i, rc;

	for (i = 0; i < 64; i++) {
		buf = NULL;
		j.now = vcon_now_ms();
		j.ctx = NULL;
		vcon_lock();
		vcon_ctx_foreach(pick_journal, &j);
		if (j.ctx) {
			buf = vcon_journal_snapshot(j.ctx, &len);
			/* marked now, so the pass moves on to the next call */
			gen = j.ctx->journal_gen;
			j.ctx->journal_gen = (unsigned int)j.ctx->nfiles + 1;
			memcpy(uuid, j.ctx->uuid, sizeof uuid);
		}
		vcon_unlock();
		if (!j.ctx)
			return;
		rc = -1;
		if (!buf)
			LM_ERR("cannot journal %s: out of memory\n", uuid);
		else {
			rc = vcon_journal_write(&vcon_spool_dir, uuid, buf, len);
			pkg_free(buf);
		}
		if (rc < 0) {
			/* try this call again in 5 s (the context may be gone by now) */
			vcon_lock();
			ctx = vcon_ctx_find(uuid);
			if (ctx) {
				ctx->journal_gen = gen;
				ctx->journal_retry_ms = vcon_now_ms() + 5000ULL;
			}
			vcon_unlock();
		}
	}
}

int vcon_writer_step(void)
{
	struct pick p;
	int wrc;
	unsigned long long backoff;

	memset(&p, 0, sizeof p);
	p.now = vcon_now_ms();
	vcon_lock();
	vcon_ctx_foreach(pick_one, &p);
	if (p.ctx) {
		p.from = p.ctx->state;
		p.nfiles = p.ctx->nfiles;
		p.ctx->state = VCON_WRITING;
	}
	vcon_unlock();
	if (!p.ctx)
		return 0;
	wrc = write_call(p.ctx, p.missing, p.force, p.nfiles);
	vcon_lock();
	switch (wrc) {
	case W_DONE:
		if (p.ctx->nfiles > p.nfiles)
			LM_WARN("vCon %s: %d media file(s) reported while it was written, "
				"not in it\n", p.ctx->uuid, p.ctx->nfiles - p.nfiles);
		vcon_ctx_free(p.ctx);
		break;
	case W_IO:
		/* 1 s, 2 s, 4 s ... up to a minute */
		p.ctx->io_failures++;
		backoff = 1000ULL << (p.ctx->io_failures < 7 ? p.ctx->io_failures - 1 : 6);
		p.ctx->retry_at_ms = vcon_now_ms() + (backoff < 60000ULL ? backoff : 60000ULL);
		p.ctx->state = p.from;
		break;
	default:
		if (wrc == W_RECHECK)
			p.ctx->retries++;
		p.ctx->retry_at_ms = vcon_now_ms() + 1000ULL;
		p.ctx->state = p.from;
		break;
	}
	vcon_unlock();
	return 1;
}

void vcon_writer_proc(int rank)
{
	(void)rank;
	for (;;) {
		/* never act on a deadline while stopping: a call cut short by the
		 * stop stays journaled, and the next start finishes it */
		if (vcon_shutting_down())
			exit(0);
		vcon_writer_tick();
		while (vcon_writer_step())
			if (vcon_shutting_down())
				exit(0);
		vcon_writer_journal();
		usleep(100 * 1000);
	}
}

/* Room for "<spool>/.pending/<uuid>.journal" and the like, and for
 * "<media_url_base><name>" in a 512-byte URL. */
#define SPOOL_MAX 512
#define URL_BASE_MAX 384

const char *vcon_config_error(void)
{
	if (!vcon_spool_dir.s || !vcon_spool_dir.len)
		return "spool_dir is required";
	if (vcon_spool_dir.len >= SPOOL_MAX)
		return "spool_dir is too long";
	if (vcon_media_url_base.len) {
		if (vcon_media_url_base.len < 8 || strncmp(vcon_media_url_base.s, "https://", 8))
			return "media_url_base must start with https://";
		if (vcon_media_url_base.len >= URL_BASE_MAX)
			return "media_url_base is too long";
	}
	return NULL;
}
