#include <stdlib.h>
#include "check.h"
#include "../vcon_json.h"

static void *t_realloc(void *p, size_t n) { return realloc(p, n); }
static void t_free(void *p) { free(p); }

/* Encode one string value and compare the produced JSON text. */
static void str_ok(const char *in, size_t n, const char *want)
{
	vcon_buf b;
	vcon_buf_init(&b, t_realloc, t_free);
	CHECK(vcon_json_str(&b, in, n) == 0);
	CHECK(b.err == 0);
	CHECK_MEM(b.s, b.len, want, strlen(want));
	vcon_buf_free(&b);
}

/* A string the writer must refuse: returns -1, sets err, buffer unusable. */
static void str_bad(const char *in, size_t n)
{
	vcon_buf b;
	vcon_buf_init(&b, t_realloc, t_free);
	CHECK(vcon_json_str(&b, in, n) == -1);
	CHECK(b.err != 0);
	vcon_buf_free(&b);
}

static void time_ok(long long ms, const char *want)
{
	vcon_buf b;
	vcon_buf_init(&b, t_realloc, t_free);
	CHECK(vcon_json_time(&b, ms) == 0);
	CHECK_MEM(b.s, b.len, want, strlen(want));
	vcon_buf_free(&b);
}

static void dur_ok(long long ms, const char *want)
{
	vcon_buf b;
	vcon_buf_init(&b, t_realloc, t_free);
	CHECK(vcon_json_duration(&b, ms) == 0);
	CHECK_MEM(b.s, b.len, want, strlen(want));
	vcon_buf_free(&b);
}

void test_json(void)
{
	/* plain, empty */
	str_ok("alice", 5, "\"alice\"");
	str_ok("", 0, "\"\"");
	/* quote and backslash */
	str_ok("a\"b", 3, "\"a\\\"b\"");
	str_ok("C:\\x\\", 5, "\"C:\\\\x\\\\\"");
	str_ok("\\\"", 2, "\"\\\\\\\"\"");
	/* control characters: short forms and \u00XX, CR/LF header injection */
	str_ok("a\r\nb\tc", 6, "\"a\\r\\nb\\tc\"");
	str_ok("\b\f", 2, "\"\\b\\f\"");
	str_ok("\x01\x1f", 2, "\"\\u0001\\u001f\"");
	/* DEL and '/' need no escaping */
	str_ok("a/b\x7f", 4, "\"a/b\x7f\"");
	/* valid UTF-8 passes through: 2, 3, 4 byte forms */
	str_ok("Jos\xc3\xa9", 5, "\"Jos\xc3\xa9\"");
	str_ok("\xe2\x82\xac", 3, "\"\xe2\x82\xac\"");
	str_ok("\xf0\x9f\x93\x9e", 4, "\"\xf0\x9f\x93\x9e\"");

	/* refused: embedded NUL (a C consumer would truncate) */
	str_bad("a\0b", 3);
	/* refused: invalid UTF-8 of every kind */
	str_bad("\xff", 1);              /* never valid */
	str_bad("\xc3", 1);              /* truncated sequence */
	str_bad("\xc3(", 2);             /* bad continuation */
	str_bad("\xc0\xaf", 2);          /* overlong '/' */
	str_bad("\xe0\x80\xaf", 3);      /* overlong 3-byte */
	str_bad("\xed\xa0\x80", 3);      /* UTF-16 surrogate */
	str_bad("\xf4\x90\x80\x80", 4);  /* above U+10FFFF */
	str_bad("\x80", 1);              /* stray continuation */

	/* RFC 3339 UTC with milliseconds */
	time_ok(0, "\"1970-01-01T00:00:00.000Z\"");
	time_ok(1797519600123LL, "\"2026-12-17T15:00:00.123Z\"");
	time_ok(951782400000LL, "\"2000-02-29T00:00:00.000Z\"");

	/* durations in seconds, shortest exact decimal of the milliseconds */
	dur_ok(0, "0");
	dur_ok(30000, "30");
	dur_ok(10, "0.01");
	dur_ok(1500, "1.5");
	dur_ok(1234, "1.234");
	dur_ok(-5, "0");               /* clock went backwards: never negative */

	/* raw appends and growth across many writes */
	{
		vcon_buf b;
		int i;
		vcon_buf_init(&b, t_realloc, t_free);
		for (i = 0; i < 10000; i++)
			vcon_buf_raw(&b, "{}", 2);
		CHECK(b.err == 0 && b.len == 20000);
		CHECK(b.s[b.len] == '\0');
		vcon_buf_free(&b);
	}
	/* allocation failure is sticky and reported */
	{
		vcon_buf b;
		vcon_buf_init(&b, NULL, t_free);  /* NULL realloc = always fails */
		vcon_buf_raw(&b, "x", 1);
		CHECK(b.err != 0);
		CHECK(vcon_json_str(&b, "y", 1) == -1);
		vcon_buf_free(&b);
	}
}
