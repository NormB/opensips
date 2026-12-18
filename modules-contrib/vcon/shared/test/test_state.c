/* Dialog events against the call state (README section 11). */
#include "t.h"

static str totag = {"ttag", 4};

void test_state(void)
{
	struct vcon_ctx *ctx;
	unsigned long long now;

	t_setup("state");
	now = vcon_now_ms();

	/* answered then ended: waits for media */
	ctx = t_call(0);
	vcon_lock();
	vcon_call_answered(ctx, now, &totag);
	CHECK(ctx->answer_ms == now && ctx->to_tag.len == 4);
	vcon_call_ended(ctx, now + 10, 30);
	CHECK(ctx->state == VCON_WAITING && ctx->end_ms == now + 10);
	CHECK(ctx->deadline_ms == now + 10 + 30000);
	/* a second end (BYE then expiry) changes nothing */
	vcon_call_ended(ctx, now + 99, 30);
	CHECK(ctx->end_ms == now + 10);
	vcon_ctx_free(ctx);

	/* no-media answered call: nothing to wait for */
	vcon_unlock();
	ctx = t_call(VCON_F_NO_MEDIA);
	vcon_lock();
	vcon_call_answered(ctx, now, &totag);
	vcon_call_ended(ctx, now, 30);
	CHECK(ctx->state == VCON_READY);
	vcon_ctx_free(ctx);

	/* failed before an answer: ready, with the code */
	vcon_unlock();
	ctx = t_call(0);
	vcon_lock();
	vcon_call_failed(ctx, now, 486);
	CHECK(ctx->state == VCON_READY && ctx->final_code == 486 && ctx->end_ms == now);
	/* a 2xx after the failure (dlg_handlers: "back to 2XX"): the call
	 * was answered after all */
	vcon_call_answered(ctx, now + 5, &totag);
	CHECK(ctx->state == VCON_ACTIVE && ctx->answer_ms == now + 5);
	CHECK(ctx->end_ms == 0 && ctx->final_code == 0);
	vcon_ctx_free(ctx);

	/* a failure after an answer is not a failure */
	vcon_unlock();
	ctx = t_call(0);
	vcon_lock();
	vcon_call_answered(ctx, now, &totag);
	vcon_call_failed(ctx, now + 1, 408);
	CHECK(ctx->state == VCON_ACTIVE && ctx->final_code == 0 && ctx->end_ms == 0);
	vcon_ctx_free(ctx);

	/* the writer owns a WRITING call: no dialog event touches it */
	vcon_unlock();
	ctx = t_call(0);
	vcon_lock();
	vcon_call_failed(ctx, now, 486);
	ctx->state = VCON_WRITING;
	vcon_call_answered(ctx, now + 1, &totag);
	CHECK(ctx->state == VCON_WRITING && ctx->answer_ms == 0 && ctx->to_tag.len == 0);
	vcon_call_ended(ctx, now + 2, 30);
	vcon_call_failed(ctx, now + 2, 500);
	vcon_call_gone(ctx, now + 2, 30);
	CHECK(ctx->state == VCON_WRITING && ctx->final_code == 486 && ctx->end_ms == now);
	vcon_ctx_free(ctx);

	/* a dialog that goes away without ending (no transaction, early
	 * dialog cleaned up): the call is over, never stuck ACTIVE */
	vcon_unlock();
	ctx = t_call(0);
	vcon_lock();
	vcon_call_gone(ctx, now, 30);
	CHECK(ctx->state == VCON_READY && ctx->end_ms == now && ctx->final_code == 0);
	vcon_ctx_free(ctx);
	vcon_unlock();
	ctx = t_call(0);
	vcon_lock();
	vcon_call_answered(ctx, now, &totag);
	vcon_call_gone(ctx, now + 1, 30);
	CHECK(ctx->state == VCON_WAITING && ctx->end_ms == now + 1);
	/* gone after a normal end changes nothing */
	vcon_call_gone(ctx, now + 50, 30);
	CHECK(ctx->end_ms == now + 1);
	vcon_ctx_free(ctx);

	/* the gauges read under the lock */
	vcon_unlock();
	ctx = t_call(0);
	CHECK(vcon_ctx_count(VCON_ACTIVE) == 1);
	CHECK(t_lock_errors == 0);
	t_teardown();
}
