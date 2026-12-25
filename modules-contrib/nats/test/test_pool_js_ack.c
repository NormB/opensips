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
 * What the shared pool's JetStream ack handler does with each ack: a
 * stored message (or a duplicate of a stored one) is reported and
 * destroyed; a message whose ack did not arrive in time, or that no
 * JetStream server answered, is resent -- the same natsMsg, so with the
 * same Nats-Msg-Id header, and with the ack wait again -- at most
 * js_publish_retries times, then reported as failed; a resend that
 * libnats refuses is reported by its cause.  In a forked process a message
 * with an id that is refused at once waits before each resend, for 15 s.
 *
 * The real pool (nats_pool.c, nats_js_retry.c) against the fake libnats
 * of nats_ut_fake.c; the handler is the one nats_pool_get_js() installs
 * in the jsOptions.  The libnats thread that calls it in production is
 * not needed: the handler is called directly, as libnats would.
 */

#include <tap.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../../globals.h"   /* process_no */
#include "../nats_js_opts.h"
#include "../nats_pool.h"
#include "../nats_js_retry.h"

#include "nats_ut.h"
#include "nats_ut_fake.h"

/* ── module callback: records the outcomes ─────────────────────── */

static int outcomes[8];
static int last_outcome = -1;
static void ack_cb(int outcome)
{
	if (outcome >= 0 && outcome < 8)
		outcomes[outcome]++;
	last_outcome = outcome;
}

#define ASSERT(c, m) ok((c), "%s", (m))

/* one ack, as libnats delivers it: pa on success, pae on error */
static void ack_ok(int i, bool duplicate)
{
	jsPubAck pa;

	memset(&pa, 0, sizeof pa);
	pa.Stream = "S";
	pa.Sequence = 1;
	pa.Duplicate = duplicate;
	nf.ack_handler((jsCtx *)nats_ut_fake_obj(), (natsMsg *)&nf.msgs[i], &pa, NULL, NULL);
}

static void ack_err(int i, natsStatus err, int jerr)
{
	jsPubAckErr pae;

	memset(&pae, 0, sizeof pae);
	pae.Err = err;
	pae.ErrCode = (jsErrCode)jerr;
	pae.ErrText = "fake error";
	nf.ack_handler((jsCtx *)nats_ut_fake_obj(), (natsMsg *)&nf.msgs[i], NULL, &pae, NULL);
}

static void reset(void)
{
	memset(outcomes, 0, sizeof outcomes);
	memset(nf.destroyed, 0, sizeof nf.destroyed);
	nf.n_resend = 0;
	nf.last_resent = NULL;
	nf.last_maxwait = -1;
	nf.last_msgid = "unset";
	last_outcome = -1;
	nf.resend_status = NATS_OK;
}

/* ── refused at once: the resend waits ──────────────────────────── */

extern int64_t nats_ut_clock_skip_ms;

static int lines(const char *text)
{
	const char *p = nats_ut_log();
	int n = 0;

	for (; (p = strstr(p, text)); p += strlen(text))
		n++;
	return n;
}

/* the thread of the pool resends: wait up to 5 s for the @n-th */
static int resent(int n)
{
	int i;

	for (i = 0; i < 5000 && outcomes[NATS_PUB_ACK_RETRIED] < n; i++)
		usleep(1000);
	return nf.n_resend == n && outcomes[NATS_PUB_ACK_RETRIED] == n;
}

static int start(void)
{
	nats_pool_set_pub_ack_cb(ack_cb);
	if (nats_pool_register("nats://127.0.0.1:4222", "test", 2000, 3) != 0 ||
			!nats_pool_get() || !nats_pool_get_js() || !nf.ack_handler)
		return 0;
	reset();
	nf.msg_id = "call-7:started";
	return 1;
}

static int s_refused_waits(void)
{
	int64_t skip;

	if (!start())
		return 0;
	ack_err(0, NATS_NO_RESPONDERS, 0);
	/* not in the callback, and nothing is reported yet */
	if (nf.n_resend != 0 || last_outcome != -1 || nf.destroyed[0])
		return 0;
	usleep(50000);
	if (nf.n_resend != 0 || !resent(1) || nf.last_msgid != NULL)
		return 0;
	/* more often than js_publish_retries, until 15 s are over */
	for (skip = 2; skip <= 5; skip++) {
		nats_ut_clock_skip_ms += 3000;
		ack_err(0, NATS_ERR, JSClusterNotAvailErr);
		if (!resent((int)skip))
			return 0;
	}
	ack_ok(0, true);
	return last_outcome == NATS_PUB_ACK_DUPLICATE && nf.destroyed[0] == 1
		&& nats_js_retry_tracked() == 0 && lines("message lost") == 0;
}

static int s_refused_given_up(void)
{
	if (!start())
		return 0;
	ack_err(1, NATS_NO_RESPONDERS, 0);
	if (!resent(1))
		return 0;
	nats_ut_clock_skip_ms += 15000;
	ack_err(1, NATS_NO_RESPONDERS, 0);
	return nf.n_resend == 1 && outcomes[NATS_PUB_ACK_FAILED] == 1
		&& nf.destroyed[1] == 1 && nats_js_retry_tracked() == 0
		&& lines("id 'call-7:started', subject 'voice.events' "
			"(fake error)") == 1;
}

static int s_lost_ones_counted(void)
{
	int i;

	if (!start())
		return 0;
	for (i = 0; i < 25; i++)
		ack_err(0, NATS_ERR, JSStreamMessageExceedsMaximumErr);
	if (outcomes[NATS_PUB_ACK_FAILED] != 25 || lines("message lost") != 20 ||
			lines("more since") != 0)
		return 0;
	nats_ut_clock_skip_ms += 10000;
	ack_err(0, NATS_ERR, JSStreamMessageExceedsMaximumErr);
	return lines("message lost") == 21 &&
		lines("; 5 more since the last such line") == 1;
}

static int s_list_full(void)
{
	static char many[NATS_JS_PUBLISH_ASYNC_MAX_PENDING + 1];
	jsPubAckErr pae;
	int i, before;

	if (!start())
		return 0;
	memset(&pae, 0, sizeof pae);
	pae.Err = NATS_NO_RESPONDERS;
	pae.ErrText = "fake error";
	for (i = 0; i < NATS_JS_PUBLISH_ASYNC_MAX_PENDING; i++) {
		nats_ut_clock_skip_ms -= 10;   /* nothing gets due meanwhile */
		nf.ack_handler((jsCtx *)nats_ut_fake_obj(), (natsMsg *)&many[i],
			NULL, &pae, NULL);
	}
	before = outcomes[NATS_PUB_ACK_FAILED];
	nf.ack_handler((jsCtx *)nats_ut_fake_obj(), (natsMsg *)&many[i], NULL,
		&pae, NULL);
	i = outcomes[NATS_PUB_ACK_FAILED];
	/* the stop gives up the others */
	nats_pool_drain_timeout_ms = 1;
	nats_pool_destroy();
	return before == 0 && i == 1 && nats_js_retry_tracked() == 0 &&
		outcomes[NATS_PUB_ACK_FAILED] == NATS_JS_PUBLISH_ASYNC_MAX_PENDING + 1;
}

static int s_stop_gives_up(void)
{
	if (!start())
		return 0;
	ack_err(0, NATS_NO_RESPONDERS, 0);
	nats_pool_at_exit();
	if (nf.n_resend != 0 || nf.seq != 0 || nf.destroyed[0] != 1 ||
			lines("id 'call-7:started'") != 1)
		return 0;
	/* one refused after that does not start the thread again */
	ack_err(1, NATS_NO_RESPONDERS, 0);
	usleep(150000);
	return nf.n_resend == 0 && nf.destroyed[1] == 1;
}

static int s_stop_in_signal_handler(void)
{
	sigset_t term, old;
	int left_alone;

	if (!start())
		return 0;
	ack_err(0, NATS_NO_RESPONDERS, 0);
	sigemptyset(&term);
	sigaddset(&term, SIGTERM);
	pthread_sigmask(SIG_BLOCK, &term, &old);
	nats_pool_at_exit();
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	left_alone = nf.destroyed[0] == 0 && lines("message lost") == 0;
	nats_pool_at_exit();
	return left_alone && nf.destroyed[0] == 1;
}

static int s_without_id_as_before(void)
{
	if (!start())
		return 0;
	nf.msg_id = NULL;
	ack_err(0, NATS_NO_RESPONDERS, 0);
	return nf.n_resend == 1 && last_outcome == NATS_PUB_ACK_RETRIED;
}

static int s_before_the_fork(void)
{
	if (!start())
		return 0;
	ack_err(0, NATS_NO_RESPONDERS, 0);
	return nf.n_resend == 1 && last_outcome == NATS_PUB_ACK_RETRIED;
}

static void refused(void)
{
	int proc = process_no;

	process_no = 1;
	nats_ut_run("refused at once: resent after a wait, for up to 15 s",
		s_refused_waits);
	nats_ut_run("...then lost: counted, and named in the log",
		s_refused_given_up);
	nats_ut_run("many lost: 20 lines, the next one tells how many had none",
		s_lost_ones_counted);
	nats_ut_run("4096 messages wait at most", s_list_full);
	nats_ut_run("a stop does not wait for a resend: lost, and named",
		s_stop_gives_up);
	nats_ut_run("...but not inside the SIGTERM handler",
		s_stop_in_signal_handler);
	nats_ut_run("a message without an id is resent at once, 3 times",
		s_without_id_as_before);
	process_no = 0;
	nats_ut_run("before the fork there is no wait either", s_before_the_fork);
	process_no = proc;
}

void nats_ut_pool_js_ack(void)
{
	int i;

	nats_ut_begin();
	nats_pool_js_ack_timeout_ms = 700;
	nats_pool_js_publish_retries = 3;
	nats_pool_set_pub_ack_cb(ack_cb);

	if (nats_pool_register("nats://127.0.0.1:4222", "test", 2000, 3) != 0 ||
	    !nats_pool_get() || !nats_pool_get_js() || !nf.ack_handler) {
		nats_ut_end();
		fail("pool setup: the ack handler was not installed");
		return;
	}

	/* stored and duplicate acks */
	reset();
	ack_ok(0, false);
	ASSERT(last_outcome == NATS_PUB_ACK_OK, "a positive ack reports OK");
	ASSERT(nf.destroyed[0] == 1 && nf.n_resend == 0, "...and destroys the message, no resend");
	reset();
	ack_ok(0, true);
	ASSERT(last_outcome == NATS_PUB_ACK_DUPLICATE,
		"an ack flagged duplicate reports DUPLICATE");
	ASSERT(nf.destroyed[0] == 1 && nf.n_resend == 0, "...and destroys the message");

	/* a missing ack is retried, bounded */
	reset();
	ack_err(1, NATS_TIMEOUT, 0);
	ASSERT(nf.n_resend == 1 && nf.last_resent == (natsMsg *)&nf.msgs[1],
		"a timed-out ack resends the same natsMsg");
	ASSERT(nf.last_maxwait == 700, "the resend waits js_ack_timeout_ms for its ack");
	ASSERT(nf.last_msgid == NULL,
		"the resend sets no new MsgId (the message keeps its Nats-Msg-Id header)");
	ASSERT(last_outcome == NATS_PUB_ACK_RETRIED && nf.destroyed[1] == 0,
		"...reports RETRIED and leaves the message to libnats");
	ack_err(1, NATS_TIMEOUT, 0);
	ack_err(1, NATS_TIMEOUT, 0);
	ASSERT(nf.n_resend == 3 && outcomes[NATS_PUB_ACK_RETRIED] == 3,
		"three timeouts, three resends (js_publish_retries=3)");
	ack_err(1, NATS_TIMEOUT, 0);
	ASSERT(nf.n_resend == 3, "the fourth timeout is not resent");
	ASSERT(last_outcome == NATS_PUB_ACK_FAILED && nf.destroyed[1] == 1,
		"...reports FAILED and destroys the message");
	ASSERT(nats_js_retry_tracked() == 0, "...and the retry table forgets it");

	/* a retried message that is then stored */
	reset();
	ack_err(2, NATS_NO_RESPONDERS, 0);
	ASSERT(nf.n_resend == 1 && last_outcome == NATS_PUB_ACK_RETRIED,
		"no responders is resent");
	ack_ok(2, true);
	ASSERT(last_outcome == NATS_PUB_ACK_DUPLICATE && nf.destroyed[2] == 1,
		"the resend acked as a duplicate reports DUPLICATE");
	ASSERT(nats_js_retry_tracked() == 0, "...and the retry table forgets it");
	reset();
	ack_err(2, NATS_ERR, JSClusterNotAvailErr);
	ASSERT(nf.n_resend == 1, "JetStream temporarily unavailable is resent");
	ack_ok(2, false);
	ASSERT(nats_js_retry_tracked() == 0 && nf.destroyed[2] == 1,
		"stored after a resend: forgotten and destroyed");
	reset();
	for (i = 0; i < 3; i++)
		ack_err(2, NATS_TIMEOUT, 0);
	ack_ok(2, false);
	ack_err(2, NATS_TIMEOUT, 0);
	ASSERT(nf.n_resend == 4,
		"a message stored after its retries starts a fresh count if reused");
	ack_ok(2, false);

	/* errors that are not retried */
	reset();
	ack_err(3, NATS_ERR, JSStreamMessageExceedsMaximumErr);
	ASSERT(nf.n_resend == 0 && last_outcome == NATS_PUB_ACK_FAILED &&
		nf.destroyed[3] == 1, "message too big: FAILED, not resent");
	reset();
	ack_err(3, NATS_ERR, JSStreamNotFoundErr);
	ASSERT(nf.n_resend == 0 && last_outcome == NATS_PUB_ACK_FAILED,
		"no stream: FAILED, not resent");

	/* a resend that libnats refuses */
	reset();
	nf.resend_status = NATS_INSUFFICIENT_BUFFER;
	ack_err(0, NATS_TIMEOUT, 0);
	ASSERT(nf.n_resend == 1 && last_outcome == NATS_PUB_ACK_FAILED_BUFFER_FULL,
		"reconnect buffer full: FAILED_BUFFER_FULL");
	ASSERT(nf.destroyed[0] == 1 && nats_js_retry_tracked() == 0,
		"...the message is destroyed and forgotten");
	reset();
	nf.resend_status = NATS_TIMEOUT;
	ack_err(0, NATS_TIMEOUT, 0);
	ASSERT(last_outcome == NATS_PUB_ACK_FAILED_PENDING_FULL && nf.destroyed[0] == 1,
		"too many acks pending: FAILED_PENDING_FULL");
	reset();
	nf.resend_status = NATS_CONNECTION_CLOSED;
	ack_err(0, NATS_TIMEOUT, 0);
	ASSERT(last_outcome == NATS_PUB_ACK_FAILED && nf.destroyed[0] == 1,
		"any other refusal: FAILED");
	ASSERT(nats_js_retry_tracked() == 0, "nothing left in the retry table");

	/* js_publish_retries=0 */
	reset();
	nats_pool_js_publish_retries = 0;
	ack_err(1, NATS_TIMEOUT, 0);
	ASSERT(nf.n_resend == 0 && last_outcome == NATS_PUB_ACK_FAILED &&
		nf.destroyed[1] == 1, "a timeout is FAILED at once");

	/* no module callback */
	reset();
	nats_pool_set_pub_ack_cb(NULL);
	ack_ok(0, false);
	ASSERT(nf.destroyed[0] == 1 && last_outcome == -1,
		"without a callback the message is still destroyed");

	nats_ut_end();
	refused();
}
