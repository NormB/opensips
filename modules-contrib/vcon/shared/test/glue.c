/* vcon shared-layer tests: the proxy side of vcon_glue.h. */
#include <stdarg.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include "t.h"
#include "../../core/vcon_media.h"

int t_locked, t_lock_errors;
char t_log[8192];
long t_stats[VCON_ST_COUNT];
int t_ready_count, t_ready_journal_present, t_ticks;
char t_ready_status[32], t_ready_path[1024];

str vcon_spool_dir, vcon_media_dir, vcon_media_url_base, vcon_server_id;
int vcon_inline_max_bytes = 5000000, vcon_complete_retries = 2, vcon_single_settle = 0;

static char spool[512], media[512];

void t_logf(const char *lvl, const char *fmt, ...)
{
	va_list ap;
	size_t l = strlen(t_log);

	if (l + 256 >= sizeof t_log)
		l = 0;
	l += (size_t)snprintf(t_log + l, sizeof t_log - l, "%s: ", lvl);
	va_start(ap, fmt);
	vsnprintf(t_log + l, sizeof t_log - l, fmt, ap);
	va_end(ap);
}

void vcon_stat_add(enum vcon_stat st, long n)
{
	t_stats[st] += n;
}

void vcon_raise_ready(const char *uuid, const char *path, const str *call_id,
		const char *media_status)
{
	(void)call_id;
	t_ready_count++;
	snprintf(t_ready_status, sizeof t_ready_status, "%s", media_status);
	snprintf(t_ready_path, sizeof t_ready_path, "%s", path);
	t_ready_journal_present = t_exists("%s/.pending/%s.journal", uuid);
}

int vcon_shutting_down(void)
{
	return 0;
}

void vcon_writer_tick(void)
{
	t_ticks++;
}

int t_exists(const char *fmt, const char *uuid)
{
	char p[1024];
	struct stat st;

	snprintf(p, sizeof p, fmt, vcon_spool_dir.s, uuid);
	return stat(p, &st) == 0;
}

const char *t_setup(const char *name)
{
	static str dom = {"test.example.com", 16};
	char cmd[2000];

	t_teardown();
	snprintf(spool, sizeof spool, "out/%s/spool", name);
	snprintf(media, sizeof media, "out/%s/media", name);
	snprintf(cmd, sizeof cmd, "mkdir -p %s/.tmp %s/.pending %s", spool, spool, media);
	if (system(cmd) != 0)
		abort();
	vcon_spool_dir.s = spool;
	vcon_spool_dir.len = (int)strlen(spool);
	vcon_media_dir.s = media;
	vcon_media_dir.len = (int)strlen(media);
	vcon_media_url_base.s = "https://media.example.com/r/";
	vcon_media_url_base.len = (int)strlen(vcon_media_url_base.s);
	vcon_server_id.s = "test.example.com";
	vcon_server_id.len = 16;
	memset(t_stats, 0, sizeof t_stats);
	t_ready_count = 0;
	t_ready_status[0] = t_ready_path[0] = t_log[0] = '\0';
	if (vcon_state_init(16, &dom) < 0)
		abort();
	return spool;
}

void t_teardown(void)
{
	vcon_state_destroy();
}

struct vcon_ctx *t_call(unsigned int flags)
{
	static str a = {"sip:a@example.com", 17}, an = {"Alice", 5},
		b = {"sip:b@example.com", 17}, bn = {"", 0}, sid = {"", 0},
		cid = {"call-1@example.com", 18}, ft = {"ftag", 4};
	const str *v[7] = {&a, &an, &b, &bn, &sid, &cid, &ft};
	struct vcon_ctx *ctx = vcon_ctx_new();

	if (!ctx || vcon_ctx_set_strings(ctx, v) < 0)
		abort();
	ctx->flags = flags;
	ctx->invite_ms = vcon_now_ms() - 5000;
	return ctx;
}

void t_wav(const char *name, int ms)
{
	char p[1024], cmd[2200];

	snprintf(p, sizeof p, "%s/%s", vcon_media_dir.s, name);
	snprintf(cmd, sizeof cmd, "python3 -I ../../test/mkwav.py --ms %d %s > /dev/null", ms, p);
	if (system(cmd) != 0)
		abort();
}
