/*
 * vcon module: the pending journal (README section 11).
 *
 * A call waiting for its media is kept in <spool_dir>/.pending/<uuid>.journal
 * so that a restart between the BYE and the recorder's notice loses
 * nothing.  Only the writer process writes and removes journals; mod_init
 * reads them back before the processes fork.
 *
 * Format, one item per line, every string base64url (SIP header bytes are
 * not necessarily UTF-8, and never contain a newline once encoded):
 *
 *   vcon-pending 1
 *   uuid <uuid>
 *   flags <n>  invite <ms>  answer <ms>  end <ms>  code <n>
 *   caller_uri <b64> ... from_tag <b64>  to_tag <b64>
 *   file <b64 name> <b64 tag> <start ms>        (0..VCON_MAX_FILES times)
 *   end-of-journal
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "vcon_glue.h"
#include "../core/vcon_b64.h"
#include "../core/vcon_name.h"
#include "../core/vcon_uuid.h"
#include "vcon_state.h"
#include "vcon_journal.h"

#define JOURNAL_MAX (64 * 1024)
#define JOURNAL_SUFFIX ".journal"

static const char *str_keys[8] = { "caller_uri", "caller_name", "callee_uri",
	"callee_name", "session_id", "call_id", "from_tag", "to_tag" };

static str *ctx_str(struct vcon_ctx *ctx, int i)
{
	str *v[8] = { &ctx->caller_uri, &ctx->caller_name, &ctx->callee_uri,
		&ctx->callee_name, &ctx->session_id, &ctx->call_id, &ctx->from_tag,
		&ctx->to_tag };
	return v[i];
}

/* ---- writing (writer process) ---------------------------------------- */

static int put(char *buf, size_t cap, size_t *o, const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));

static int put(char *buf, size_t cap, size_t *o, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf + *o, cap - *o, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= cap - *o)
		return -1;
	*o += (size_t)n;
	return 0;
}

static int put_b64(char *buf, size_t cap, size_t *o, const char *s, size_t n)
{
	size_t len = vcon_b64url_encode((const unsigned char *)s, n, buf + *o, cap - *o);

	if (len == (size_t)-1)
		return -1;
	*o += len;
	return 0;
}

char *vcon_journal_snapshot(struct vcon_ctx *ctx, size_t *len)
{
	size_t cap = 512, o = 0;
	char *buf;
	int i;

	for (i = 0; i < 8; i++)
		cap += 16 + vcon_b64url_len((size_t)ctx_str(ctx, i)->len);
	cap += (size_t)ctx->nfiles * (32 + vcon_b64url_len(sizeof ctx->files[0].name)
		+ vcon_b64url_len(sizeof ctx->files[0].tag));
	buf = pkg_malloc(cap);
	if (!buf)
		return NULL;
	if (put(buf, cap, &o, "vcon-pending 1\nuuid %s\nflags %u\ninvite %llu\n"
			"answer %llu\nend %llu\ncode %d\n", ctx->uuid, ctx->flags,
			ctx->invite_ms, ctx->answer_ms, ctx->end_ms, ctx->final_code) < 0)
		goto error;
	for (i = 0; i < 8; i++) {
		str *v = ctx_str(ctx, i);
		if (put(buf, cap, &o, "%s ", str_keys[i]) < 0
				|| put_b64(buf, cap, &o, v->s, v->len > 0 ? (size_t)v->len : 0) < 0
				|| put(buf, cap, &o, "\n") < 0)
			goto error;
	}
	for (i = 0; i < ctx->nfiles; i++) {
		struct vcon_file *f = &ctx->files[i];
		if (put(buf, cap, &o, "file ") < 0
				|| put_b64(buf, cap, &o, f->name, strlen(f->name)) < 0
				|| put(buf, cap, &o, " ") < 0
				|| put_b64(buf, cap, &o, f->tag, strlen(f->tag)) < 0
				|| put(buf, cap, &o, " %llu\n", f->start_ms) < 0)
			goto error;
	}
	if (put(buf, cap, &o, "end-of-journal\n") < 0)
		goto error;
	*len = o;
	return buf;
error:
	pkg_free(buf);
	return NULL;
}

int vcon_journal_write(const str *spool, const char *uuid, const char *buf, size_t len)
{
	char tmp[1024], dst[1024];
	int fd;
	ssize_t w;
	size_t done = 0;

	if (snprintf(tmp, sizeof tmp, "%.*s/.tmp/%s.journal", spool->len, spool->s, uuid)
			>= (int)sizeof tmp
			|| snprintf(dst, sizeof dst, "%.*s/.pending/%s" JOURNAL_SUFFIX, spool->len,
				spool->s, uuid) >= (int)sizeof dst)
		return -1;
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0640);
	if (fd < 0) {
		LM_ERR("cannot create %s: %s\n", tmp, strerror(errno));
		return -1;
	}
	while (done < len) {
		w = write(fd, buf + done, len - done);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			LM_ERR("cannot write %s: %s\n", tmp, strerror(errno));
			close(fd);
			unlink(tmp);
			return -1;
		}
		done += (size_t)w;
	}
	if (fsync(fd) < 0 || close(fd) < 0 || rename(tmp, dst) < 0) {
		LM_ERR("cannot publish %s: %s\n", dst, strerror(errno));
		unlink(tmp);
		return -1;
	}
	return 0;
}

void vcon_journal_remove(const str *spool, const char *uuid)
{
	char path[1024];

	if (snprintf(path, sizeof path, "%.*s/.pending/%s" JOURNAL_SUFFIX, spool->len,
			spool->s, uuid) >= (int)sizeof path)
		return;
	if (unlink(path) < 0 && errno != ENOENT)
		LM_WARN("cannot remove %s: %s\n", path, strerror(errno));
}

/* ---- reading (mod_init) -------------------------------------------- */

/* One line: "<key> <value>" with value up to the newline; NULL at the end. */
static char *next_line(char **p, char *end, const char *key, size_t *vlen)
{
	char *nl, *v;
	size_t kl = strlen(key);

	if (*p >= end)
		return NULL;
	nl = memchr(*p, '\n', (size_t)(end - *p));
	if (!nl || (size_t)(nl - *p) < kl + 1 || memcmp(*p, key, kl) || (*p)[kl] != ' ')
		return NULL;
	v = *p + kl + 1;
	*vlen = (size_t)(nl - v);
	*p = nl + 1;
	return v;
}

static int get_ull(char **p, char *end, const char *key, unsigned long long *out)
{
	char num[24], *v, *e;
	size_t n;

	v = next_line(p, end, key, &n);
	if (!v || !n || n >= sizeof num)
		return -1;
	memcpy(num, v, n);
	num[n] = '\0';
	if (num[0] < '0' || num[0] > '9')
		return -1;
	errno = 0;
	*out = strtoull(num, &e, 10);
	return *e || errno ? -1 : 0;
}

/* Restore one journal into a new context; -1 leaves the file alone. */
static int restore_one(const char *uuid, char *p, char *end, int media_wait,
		const char **why)
{
	unsigned long long n, flags, inv, ans, endms, code;
	static unsigned char dec[8][JOURNAL_MAX / 2];   /* mod_init only */
	size_t dlen[8], vlen;
	str sv[8];
	const str *v7[7];
	struct vcon_ctx *ctx;
	char *v;
	int i, nf = 0;
	struct vcon_file files[VCON_MAX_FILES];

	*why = "malformed";
	if (end - p < 15 || memcmp(p, "vcon-pending 1\n", 15))
		return -1;
	p += 15;
	v = next_line(&p, end, "uuid", &vlen);
	if (!v || vlen != VCON_UUID_STRLEN || memcmp(v, uuid, VCON_UUID_STRLEN)) {
		*why = "uuid does not match the file name";
		return -1;
	}
	if (get_ull(&p, end, "flags", &flags) < 0 || flags > 0xffff
			|| get_ull(&p, end, "invite", &inv) < 0
			|| get_ull(&p, end, "answer", &ans) < 0
			|| get_ull(&p, end, "end", &endms) < 0
			|| get_ull(&p, end, "code", &code) < 0 || code > 699)
		return -1;
	for (i = 0; i < 8; i++) {
		v = next_line(&p, end, str_keys[i], &vlen);
		if (!v)
			return -1;
		dlen[i] = vcon_b64url_decode(v, vlen, dec[i], sizeof dec[i]);
		if (dlen[i] == (size_t)-1)
			return -1;
		sv[i].s = (char *)dec[i];
		sv[i].len = (int)dlen[i];
	}
	memset(files, 0, sizeof files);
	while ((v = next_line(&p, end, "file", &vlen))) {
		char *sp1, *sp2, *e, num[24];
		size_t a, b;
		vcon_media_name mn;

		if (nf >= VCON_MAX_FILES)
			return -1;
		sp1 = memchr(v, ' ', vlen);
		sp2 = sp1 ? memchr(sp1 + 1, ' ', (size_t)(v + vlen - sp1 - 1)) : NULL;
		if (!sp2 || (size_t)(v + vlen - sp2 - 1) >= sizeof num)
			return -1;
		a = vcon_b64url_decode(v, (size_t)(sp1 - v), (unsigned char *)files[nf].name,
			sizeof files[nf].name - 1);
		b = vcon_b64url_decode(sp1 + 1, (size_t)(sp2 - sp1 - 1),
			(unsigned char *)files[nf].tag, sizeof files[nf].tag - 1);
		if (a == (size_t)-1 || b == (size_t)-1 || memchr(files[nf].tag, '\0', b))
			return -1;
		files[nf].name[a] = '\0';
		files[nf].tag[b] = '\0';
		/* the same check a notice gets: only this call's own file names */
		if (vcon_name_parse(uuid, files[nf].name, a, &mn) < 0)
			return -1;
		memcpy(num, sp2 + 1, (size_t)(v + vlen - sp2 - 1));
		num[v + vlen - sp2 - 1] = '\0';
		if (num[0] < '0' || num[0] > '9')
			return -1;
		errno = 0;
		files[nf].start_ms = strtoull(num, &e, 10);
		if (*e || errno)
			return -1;
		files[nf].seen_size = -1;
		nf++;
	}
	if (end - p != 15 || memcmp(p, "end-of-journal\n", 15))
		return -1;

	ctx = vcon_ctx_restore(uuid);
	if (!ctx) {
		*why = "table full or uuid already tracked";
		return -1;
	}
	for (i = 0; i < 7; i++)
		v7[i] = &sv[i];
	if (vcon_ctx_set_strings(ctx, v7) < 0 || vcon_ctx_set_to_tag(ctx, &sv[7]) < 0) {
		vcon_lock();
		vcon_ctx_free(ctx);
		vcon_unlock();
		*why = "out of memory";
		return -1;
	}
	ctx->flags = (unsigned int)flags;
	ctx->invite_ms = inv;
	ctx->answer_ms = ans;
	ctx->end_ms = endms;
	ctx->final_code = (int)code;
	memcpy(ctx->files, files, sizeof files);
	ctx->nfiles = nf;
	n = vcon_now_ms();
	ctx->last_notice_ms = n;
	/* a fresh wait: the recorder retries its notice for much longer */
	ctx->deadline_ms = n + (unsigned long long)media_wait * 1000ULL;
	ctx->journal_gen = (unsigned int)nf + 1;
	/* an answered, recorded call waits for its media; any other is
	 * ready to write (its earlier write failed) */
	ctx->state = ans && !(flags & VCON_F_NO_MEDIA) ? VCON_WAITING : VCON_READY;
	return 0;
}

int vcon_journal_restore(const str *spool, int media_wait)
{
	char dir[1024], uuid[VCON_UUID_STRLEN + 1];
	static char data[JOURNAL_MAX];
	struct dirent *de;
	struct stat st;
	DIR *d;
	int dfd, fd, restored = 0;
	ssize_t got;
	size_t nl;
	const char *why;

	if (snprintf(dir, sizeof dir, "%.*s/.pending", spool->len, spool->s) >= (int)sizeof dir)
		return -1;
	d = opendir(dir);
	if (!d) {
		LM_ERR("cannot open %s: %s\n", dir, strerror(errno));
		return -1;
	}
	dfd = dirfd(d);
	while ((de = readdir(d))) {
		if (de->d_name[0] == '.')
			continue;
		nl = strlen(de->d_name);
		if (nl != VCON_UUID_STRLEN + sizeof JOURNAL_SUFFIX - 1
				|| strcmp(de->d_name + VCON_UUID_STRLEN, JOURNAL_SUFFIX)
				|| !vcon_uuid_valid(de->d_name, VCON_UUID_STRLEN)) {
			LM_WARN("ignoring journal %s/%s: not <uuid>" JOURNAL_SUFFIX "\n", dir, de->d_name);
			continue;
		}
		memcpy(uuid, de->d_name, VCON_UUID_STRLEN);
		uuid[VCON_UUID_STRLEN] = '\0';
		{
			/* the vCon is on disk: the writer stopped between publishing it
			 * and dropping the journal.  Writing it again would raise the
			 * ready event twice, and could replace it with a worse one */
			char done[1100];

			if (snprintf(done, sizeof done, "%.*s/%s.vcon", spool->len, spool->s, uuid)
					< (int)sizeof done && access(done, F_OK) == 0) {
				LM_NOTICE("journal %s/%s: vCon already written, dropped\n", dir,
					de->d_name);
				unlinkat(dfd, de->d_name, 0);
				continue;
			}
		}
		fd = openat(dfd, de->d_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0 || fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
			LM_WARN("ignoring journal %s/%s: not a regular file\n", dir, de->d_name);
			if (fd >= 0)
				close(fd);
			continue;
		}
		got = read(fd, data, sizeof data);
		close(fd);
		if (got < 0 || got == (ssize_t)sizeof data || st.st_size != got) {
			LM_WARN("ignoring journal %s/%s: unreadable or too large\n", dir, de->d_name);
			continue;
		}
		if (restore_one(uuid, data, data + got, media_wait, &why) < 0) {
			LM_WARN("ignoring journal %s/%s: %s\n", dir, de->d_name, why);
			continue;
		}
		restored++;
	}
	closedir(d);
	if (restored)
		LM_NOTICE("restored %d call(s) waiting for media from %s\n", restored, dir);
	return restored;
}
