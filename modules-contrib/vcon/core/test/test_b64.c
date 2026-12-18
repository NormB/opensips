#include "check.h"
#include "../vcon_b64.h"

static void enc(const char *in, size_t n, const char *want)
{
	char out[256];
	size_t len = vcon_b64url_encode((const unsigned char *)in, n, out, sizeof out);
	CHECK_MEM(out, len, want, strlen(want));
	CHECK(out[len] == '\0');
	CHECK(vcon_b64url_len(n) == strlen(want));
}

static void dec_ok(const char *in, const char *want, size_t wlen)
{
	unsigned char out[256];
	size_t len = vcon_b64url_decode(in, strlen(in), out, sizeof out);
	CHECK_MEM(out, len, want, wlen);
}

static void dec_bad(const char *in, size_t n)
{
	unsigned char out[256];
	CHECK(vcon_b64url_decode(in, n, out, sizeof out) == (size_t)-1);
}

static void round_trip(void)
{
	unsigned char in[256], back[256];
	char txt[400];
	size_t i, n, len;

	for (i = 0; i < sizeof in; i++)
		in[i] = (unsigned char)(i * 151 + 7);
	for (n = 0; n <= sizeof in; n++) {
		len = vcon_b64url_encode(in, n, txt, sizeof txt);
		CHECK(vcon_b64url_decode(txt, len, back, sizeof back) == n);
		CHECK(memcmp(in, back, n) == 0);
	}
}

static void test_b64_decode(void)
{
	dec_ok("", "", 0);
	dec_ok("Zg", "f", 1);
	dec_ok("Zm8", "fo", 2);
	dec_ok("Zm9v", "foo", 3);
	dec_ok("Zm9vYmFy", "foobar", 6);
	dec_ok("-_8", "\xfb\xff", 2);
	dec_ok("YQBi", "a\0b", 3);             /* NUL comes back as data */
	/* the standard alphabet and padding are not base64url */
	dec_bad("Zg==", 4);
	dec_bad("+/8", 3);
	dec_bad("Zm9v Yg", 7);
	dec_bad("Zm9\\", 4);                  /* backslash */
	dec_bad("Zm\0v", 4);                  /* embedded NUL in the text */
	dec_bad("Z", 1);                       /* a lone 6 bits is no byte */
	dec_bad("Zm9vY", 5);
	/* the unused low bits of the last character must be zero (RFC 4648 3.5),
	 * so every byte string has exactly one spelling */
	dec_bad("Zh", 2);
	dec_bad("Zm9", 3);
	/* output too small: refused */
	{
		unsigned char out[5];
		CHECK(vcon_b64url_decode("Zm9vYmFy", 8, out, sizeof out) == (size_t)-1);
		CHECK(vcon_b64url_decode("Zm9vYmFy", 8, out, 0) == (size_t)-1);
	}
	{
		unsigned char out[6];
		CHECK(vcon_b64url_decode("Zm9vYmFy", 8, out, sizeof out) == 6);
	}
	round_trip();
}

void test_b64(void)
{
	test_b64_decode();
	/* RFC 4648 section 10 vectors, base64url alphabet, no padding (core-05 2.3) */
	enc("", 0, "");
	enc("f", 1, "Zg");
	enc("fo", 2, "Zm8");
	enc("foo", 3, "Zm9v");
	enc("foob", 4, "Zm9vYg");
	enc("fooba", 5, "Zm9vYmE");
	enc("foobar", 6, "Zm9vYmFy");
	/* the two url-safe characters, never '+' or '/' */
	enc("\xfb\xff", 2, "-_8");
	enc("\xff\xff\xff", 3, "____");
	enc("\xfb\xef\xbe", 3, "----");
	/* embedded NUL is data, not a terminator */
	enc("a\0b", 3, "YQBi");

	/* output buffer too small: refused, nothing written past the end */
	{
		char out[4] = "XXX";
		CHECK(vcon_b64url_encode((const unsigned char *)"foobar", 6, out, sizeof out) == (size_t)-1);
	}
	/* exactly big enough (8 chars + NUL) */
	{
		char out[9];
		CHECK(vcon_b64url_encode((const unsigned char *)"foobar", 6, out, sizeof out) == 8);
	}
	/* one byte short of room for the NUL */
	{
		char out[8];
		CHECK(vcon_b64url_encode((const unsigned char *)"foobar", 6, out, sizeof out) == (size_t)-1);
	}
}
