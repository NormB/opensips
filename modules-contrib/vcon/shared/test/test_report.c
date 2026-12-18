/* Media reports (README sections 5.2, 5.4). */
#include <string.h>
#include "t.h"
#include "vcon_report.h"

static int rep(struct vcon_ctx *ctx, const char *suffix)
{
	char n[64];

	snprintf(n, sizeof n, "%s%s", ctx->uuid, suffix);
	return vcon_media_report(ctx->uuid, n, strlen(n), 0, NULL, 0);
}

void test_report(void)
{
	struct vcon_ctx *ctx;
	char n[80];
	int i;

	t_setup("report");
	ctx = t_call(VCON_F_SINGLE);

	/* adversarial names: NUL inside, backslash, slash, empty, suffixes */
	snprintf(n, sizeof n, "%s-11.wav", ctx->uuid);
	n[10] = '\0';
	CHECK(vcon_media_report(ctx->uuid, n, strlen(ctx->uuid) + 13, 0, NULL, 0) == VCON_REPORT_IGNORED);
	CHECK(rep(ctx, "-0000\\001.wav") == VCON_REPORT_IGNORED);
	CHECK(rep(ctx, "-0000/001.wav") == VCON_REPORT_IGNORED);
	CHECK(vcon_media_report(ctx->uuid, "", 0, 0, NULL, 0) == VCON_REPORT_IGNORED);
	CHECK(rep(ctx, "-mix.wav") == VCON_REPORT_IGNORED);   /* single call */
	CHECK(vcon_media_report("not-a-uuid", "x", 1, 0, NULL, 0) == VCON_REPORT_IGNORED);
	CHECK(ctx->nfiles == 0);

	/* a file reported while the writer re-checks the call is kept for the
	 * next check, not dropped (the recorder does not retry a 200) */
	ctx->state = VCON_WRITING;
	CHECK(rep(ctx, "-00000001.wav") == VCON_REPORT_ACCEPTED);
	CHECK(ctx->nfiles == 1);
	ctx->state = VCON_WAITING;
	CHECK(rep(ctx, "-00000001.wav") == VCON_REPORT_ACCEPTED);   /* a retry: same file */
	CHECK(ctx->nfiles == 1);

	/* a READY call (ended unanswered) takes no media */
	ctx->state = VCON_READY;
	CHECK(rep(ctx, "-00000002.wav") == VCON_REPORT_IGNORED);
	ctx->state = VCON_WAITING;

	/* more files than a vCon keeps: the media is marked incomplete, never
	 * presented as whole */
	for (i = 2; i <= VCON_MAX_FILES; i++) {
		snprintf(n, sizeof n, "-%08x.wav", (unsigned)i);
		CHECK(rep(ctx, n) == VCON_REPORT_ACCEPTED);
	}
	CHECK(ctx->nfiles == VCON_MAX_FILES && !(ctx->flags & VCON_F_OVERFLOW));
	CHECK(rep(ctx, "-00000099.wav") == VCON_REPORT_IGNORED);
	CHECK(ctx->flags & VCON_F_OVERFLOW);
	CHECK(t_lock_errors == 0);
	t_teardown();
}
