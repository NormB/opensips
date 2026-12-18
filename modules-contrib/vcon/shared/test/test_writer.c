/* The writer (README sections 3, 6, 11), one step at a time. */
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "t.h"
#include "vcon_report.h"
#include "vcon_writer.h"
#include "vcon_journal.h"

static str totag = {"ttag", 4};

static struct vcon_ctx *ended_call(unsigned int flags)
{
	struct vcon_ctx *ctx = t_call(flags);
	unsigned long long now = vcon_now_ms();

	vcon_lock();
	vcon_call_answered(ctx, now - 4000, &totag);
	vcon_call_ended(ctx, now, 60);
	vcon_unlock();
	return ctx;
}

static int report(const char *uuid, const char *suffix)
{
	char n[64];

	snprintf(n, sizeof n, "%s%s", uuid, suffix);
	return vcon_media_report(uuid, n, strlen(n), 0, NULL, 0);
}

static void media(const char *uuid, const char *suffix, int ms)
{
	char n[64];

	snprintf(n, sizeof n, "%s%s", uuid, suffix);
	t_wav(n, ms);
}

static int exists(const char *uuid)
{
	struct vcon_ctx *ctx;

	vcon_lock();
	ctx = vcon_ctx_find(uuid);
	vcon_unlock();
	return ctx != NULL;
}

static void test_ok_and_journal_order(void)
{
	char uuid[VCON_UUID_LEN + 1];
	struct vcon_ctx *ctx;

	t_setup("w_ok");
	ctx = ended_call(0);
	memcpy(uuid, ctx->uuid, sizeof uuid);
	vcon_writer_journal();
	CHECK(t_exists("%s/.pending/%s.journal", uuid));
	media(uuid, "-mix.wav", 2000);
	CHECK(report(uuid, "-mix.wav") == VCON_REPORT_ACCEPTED);
	CHECK(vcon_writer_step() == 1);
	CHECK(t_ready_count == 1);
	CHECK_STR(t_ready_status, "ok");
	CHECK(t_exists("%s/%s.vcon", uuid));
	/* the journal is gone before anyone hears of the vCon: a restart
	 * after the event never writes it a second time */
	CHECK(!t_ready_journal_present);
	CHECK(!t_exists("%s/.pending/%s.journal", uuid));
	CHECK(!exists(uuid));
	CHECK(vcon_writer_step() == 0);
	t_teardown();
}

static void test_io_failure_keeps_the_call(void)
{
	char uuid[VCON_UUID_LEN + 1], p[1100];
	struct vcon_ctx *ctx;
	unsigned long long now;

	t_setup("w_io");
	ctx = ended_call(0);
	memcpy(uuid, ctx->uuid, sizeof uuid);
	vcon_writer_journal();
	media(uuid, "-mix.wav", 1000);
	report(uuid, "-mix.wav");
	/* the spool cannot take the file (full disk, EIO, removed .tmp) */
	snprintf(p, sizeof p, "%s/.tmp", vcon_spool_dir.s);
	CHECK(rmdir(p) == 0);
	CHECK(vcon_writer_step() == 1);
	CHECK(t_ready_count == 0);
	CHECK(exists(uuid));
	CHECK(t_exists("%s/.pending/%s.journal", uuid));
	CHECK(strstr(t_log, "cannot create") != NULL);
	vcon_lock();
	ctx = vcon_ctx_find(uuid);
	CHECK(ctx && ctx->state == VCON_WAITING && ctx->nfiles == 1);
	now = vcon_now_ms();
	CHECK(ctx && ctx->retry_at_ms >= now + 1000);   /* backs off */
	vcon_unlock();
	/* not retried before the back-off */
	CHECK(vcon_writer_step() == 0);
	CHECK(mkdir(p, 0750) == 0);
	vcon_lock();
	ctx->retry_at_ms = 0;
	vcon_unlock();
	CHECK(vcon_writer_step() == 1);
	CHECK(t_ready_count == 1);
	CHECK_STR(t_ready_status, "ok");
	CHECK(!exists(uuid));

	/* an unanswered call that cannot be written goes back to READY */
	ctx = t_call(0);
	memcpy(uuid, ctx->uuid, sizeof uuid);
	vcon_lock();
	vcon_call_failed(ctx, vcon_now_ms(), 486);
	vcon_unlock();
	CHECK(rmdir(p) == 0);
	CHECK(vcon_writer_step() == 1);
	vcon_lock();
	ctx = vcon_ctx_find(uuid);
	CHECK(ctx && ctx->state == VCON_READY);
	vcon_unlock();
	/* it is journaled too, so a restart does not lose it; the journal
	 * goes through the same spool, so that fails as well for now ... */
	vcon_writer_journal();
	CHECK(!t_exists("%s/.pending/%s.journal", uuid));
	CHECK(mkdir(p, 0750) == 0);
	/* ... and is tried again after a pause, not every pass */
	vcon_writer_journal();
	CHECK(!t_exists("%s/.pending/%s.journal", uuid));
	vcon_lock();
	CHECK(ctx->journal_retry_ms > vcon_now_ms());
	ctx->journal_retry_ms = 0;
	vcon_unlock();
	vcon_writer_journal();
	CHECK(t_exists("%s/.pending/%s.journal", uuid));
	vcon_lock();
	ctx->retry_at_ms = 0;
	vcon_unlock();
	CHECK(vcon_writer_step() == 1);
	CHECK(t_ready_count == 2);
	CHECK_STR(t_ready_status, "none");
	CHECK(!t_exists("%s/.pending/%s.journal", uuid));
	t_teardown();
}

static void test_restarted_recording(void)
{
	char uuid[VCON_UUID_LEN + 1];
	struct vcon_ctx *ctx;

	t_setup("w_restart");
	ctx = ended_call(0);
	memcpy(uuid, ctx->uuid, sizeof uuid);
	media(uuid, "-mix.wav", 1000);
	/* rtpengine-recording wrote a second file beside the first */
	media(uuid, "-mix-1.wav", 1000);
	report(uuid, "-mix.wav");
	CHECK(vcon_writer_step() == 1);
	CHECK_STR(t_ready_status, "missing");
	CHECK(strstr(t_log, "recording restarted mid-call") != NULL);
	t_teardown();
}

static void test_too_many_files(void)
{
	char uuid[VCON_UUID_LEN + 1], sfx[32];
	struct vcon_ctx *ctx;
	int i;

	t_setup("w_many");
	ctx = ended_call(VCON_F_SINGLE);
	memcpy(uuid, ctx->uuid, sizeof uuid);
	for (i = 1; i <= VCON_MAX_FILES + 1; i++) {
		snprintf(sfx, sizeof sfx, "-%08x.wav", (unsigned)i);
		media(uuid, sfx, 500);
		report(uuid, sfx);
	}
	vcon_lock();
	ctx->last_notice_ms = ctx->end_ms = 0;     /* settled */
	vcon_unlock();
	CHECK(vcon_writer_step() == 1);
	CHECK_STR(t_ready_status, "missing");
	CHECK(strstr(t_log, "more media files than a vCon keeps") != NULL);
	t_teardown();
}

static void test_restore_after_written(void)
{
	char uuid[VCON_UUID_LEN + 1], p[1100];
	struct vcon_ctx *ctx;
	static str dom = {"test.example.com", 16};
	FILE *f;

	t_setup("w_rewrite");
	ctx = ended_call(0);
	memcpy(uuid, ctx->uuid, sizeof uuid);
	vcon_writer_journal();
	/* the writer died between publishing the vCon and dropping the journal */
	snprintf(p, sizeof p, "%s/%s.vcon", vcon_spool_dir.s, uuid);
	f = fopen(p, "w");
	CHECK(f != NULL);
	if (f) {
		fputs("{}", f);
		fclose(f);
	}
	vcon_state_destroy();
	CHECK(vcon_state_init(16, &dom) == 0);
	CHECK(vcon_journal_restore(&vcon_spool_dir, 60) == 0);
	CHECK(!exists(uuid));
	CHECK(!t_exists("%s/.pending/%s.journal", uuid));
	CHECK(strstr(t_log, "already written") != NULL);
	t_teardown();
}

static void test_config(void)
{
	char longp[700];
	str saved = vcon_spool_dir, savedu = vcon_media_url_base;

	t_setup("w_config");
	CHECK(vcon_config_error() == NULL);
	memset(longp, 'a', sizeof longp - 1);
	longp[0] = '/';
	longp[sizeof longp - 1] = '\0';
	vcon_spool_dir.s = longp;
	vcon_spool_dir.len = (int)strlen(longp);
	CHECK_STR(vcon_config_error(), "spool_dir is too long");
	vcon_spool_dir.len = 0;
	CHECK_STR(vcon_config_error(), "spool_dir is required");
	vcon_spool_dir = saved;
	vcon_media_url_base.s = "http://media.example.com/";
	vcon_media_url_base.len = (int)strlen(vcon_media_url_base.s);
	CHECK_STR(vcon_config_error(), "media_url_base must start with https://");
	memcpy(longp, "https://", 8);
	vcon_media_url_base.s = longp;
	vcon_media_url_base.len = (int)strlen(longp);
	CHECK_STR(vcon_config_error(), "media_url_base is too long");
	vcon_media_url_base.len = 0;
	CHECK(vcon_config_error() == NULL);          /* inline media */
	vcon_media_url_base = savedu;
	t_teardown();
}

void test_writer(void)
{
	test_ok_and_journal_order();
	test_io_failure_keeps_the_call();
	test_restarted_recording();
	test_too_many_files();
	test_restore_after_written();
	test_config();
	CHECK(t_lock_errors == 0);
}
