#include "check.h"
#include "../vcon_uuid.h"

/* (ms, seq) pairs must be strictly increasing, whatever the clock does */
static int after(unsigned long long ms, unsigned seq, unsigned long long pms, unsigned pseq)
{
	return ms > pms || (ms == pms && seq > pseq);
}

void test_seq(void)
{
	vcon_uuid_seq st;
	unsigned long long ms, pms;
	unsigned seq, pseq;
	int i, ok;

	vcon_uuid_seq_init(&st);

	/* a new millisecond seeds from the random input, top bit clear (rollover room) */
	vcon_uuid_next(&st, 1000, 0xfff, &ms, &seq);
	CHECK(ms == 1000 && seq == 0x7ff);
	vcon_uuid_next(&st, 2000, 0x123, &ms, &seq);
	CHECK(ms == 2000 && seq == 0x123);

	/* same millisecond: counter increments, random input ignored */
	vcon_uuid_next(&st, 2000, 0x000, &ms, &seq);
	CHECK(ms == 2000 && seq == 0x124);

	/* clock stepped backwards: timestamp never goes back, order kept */
	pms = ms; pseq = seq;
	vcon_uuid_next(&st, 1500, 0x000, &ms, &seq);
	CHECK(ms == 2000 && seq == 0x125);
	CHECK(after(ms, seq, pms, pseq));

	/* counter wrap inside one millisecond advances the timestamp */
	vcon_uuid_seq_init(&st);
	vcon_uuid_next(&st, 5000, 0x7ff, &ms, &seq);
	pms = ms; pseq = seq; ok = 1;
	for (i = 0; i < 10000; i++) {
		vcon_uuid_next(&st, 5000, (unsigned)i, &ms, &seq);
		if (!after(ms, seq, pms, pseq) || seq > 0xfff)
			ok = 0;
		pms = ms; pseq = seq;
	}
	CHECK(ok);
	CHECK(ms > 5000);           /* ran past one millisecond's worth */

	/* once the real clock catches up, it is used again */
	vcon_uuid_next(&st, 9000, 0x001, &ms, &seq);
	CHECK(ms == 9000 && seq == 0x001);
}
