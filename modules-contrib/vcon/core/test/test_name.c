#include "check.h"
#include "../vcon_name.h"

#define U "01a28484-69fb-8000-826e-31e807de07dc"
#define U2 "01a28484-69fb-8000-826e-31e807de07dd"

static void name_ok(const char *uuid, const char *name, int want_mix, const char *want_type, int want_fmt)
{
	vcon_media_name m;
	CHECK(vcon_name_parse(uuid, name, strlen(name), &m) == 0);
	CHECK(m.mixed == want_mix);
	CHECK_STR(m.type, want_type);
	CHECK(m.fmt == want_fmt);
}

static void name_bad(const char *uuid, const char *name, size_t len)
{
	vcon_media_name m;
	CHECK(vcon_name_parse(uuid, name, len, &m) == -1);
}

static void meta_ok(const char *meta, const char *want)
{
	char out[VCON_UUID_STRLEN + 1];
	CHECK(vcon_meta_uuid(meta, strlen(meta), out) == 0);
	CHECK_STR(out, want);
}

static void meta_bad(const char *meta, size_t len)
{
	char out[VCON_UUID_STRLEN + 1];
	CHECK(vcon_meta_uuid(meta, len, out) == -1);
}

void test_name(void)
{
	/* accepted: exactly <uuid>-<type>.<fmt> */
	name_ok(U, U "-mix.wav", 1, "mix", VCON_FMT_WAV);
	name_ok(U, U "-mix.mp3", 1, "mix", VCON_FMT_MP3);
	name_ok(U, U "-0a1b2c3d.wav", 0, "0a1b2c3d", VCON_FMT_WAV);

	/* refused: anything else */
	name_bad(U, U2 "-mix.wav", strlen(U2 "-mix.wav"));          /* another call */
	name_bad(U, U "-mix-1.wav", strlen(U "-mix-1.wav"));        /* collision suffix */
	name_bad(U, U "-mix.wav.wav", strlen(U "-mix.wav.wav"));
	name_bad(U, U "-mix", strlen(U "-mix"));                    /* no extension */
	name_bad(U, U "-mix.WAV", strlen(U "-mix.WAV"));
	name_bad(U, U "-mix.pcap", strlen(U "-mix.pcap"));
	name_bad(U, U "-0A1B2C3D.wav", strlen(U "-0A1B2C3D.wav"));  /* SSRC is lowercase */
	name_bad(U, U "-0a1b2c3.wav", strlen(U "-0a1b2c3.wav"));    /* 7 hex digits */
	name_bad(U, U "-0a1b2c3d0.wav", strlen(U "-0a1b2c3d0.wav"));
	name_bad(U, U "-0a1b2c3g.wav", strlen(U "-0a1b2c3g.wav"));
	name_bad(U, "/var/lib/" U "-mix.wav", strlen("/var/lib/" U "-mix.wav"));
	name_bad(U, "../" U "-mix.wav", strlen("../" U "-mix.wav"));
	name_bad(U, U "-mix.wav\0../x", strlen(U "-mix.wav") + 5); /* embedded NUL */
	name_bad(U, U "-mix.wav\r\n", strlen(U "-mix.wav") + 2);
	name_bad(U, U "\\-mix.wav", strlen(U "\\-mix.wav"));
	name_bad(U, "", 0);
	name_bad(U, ".", 1);
	name_bad(U, "..", 2);

	/* rtpengine metadata: k:v|k:v, our key is "vcon" */
	meta_ok("vcon:" U, U);
	meta_ok("other:x|vcon:" U, U);
	meta_ok("vcon:" U "|other:x", U);
	meta_ok("a:b|vcon:" U "|c:d", U);
	meta_bad("", 0);
	meta_bad("other:x", 7);
	meta_bad("vcon:", 5);
	meta_bad("vcon:not-a-uuid", 15);
	meta_bad("vcon:" U "x", strlen("vcon:" U "x"));
	meta_bad("vcon:" U, strlen("vcon:" U) - 1);               /* truncated */
	meta_bad("vcon:01A28484-69FB-8000-826E-31E807DE07DC", 41);   /* uppercase: not ours */
	meta_bad("xvcon:" U, strlen("xvcon:" U));                    /* key must match exactly */
	meta_bad("vcon :" U, strlen("vcon :" U));
	meta_bad("vcon:" U "\0", strlen("vcon:" U) + 1);
	/* two vcon keys disagreeing: ambiguous, refuse */
	meta_bad("vcon:" U "|vcon:" U2, strlen("vcon:" U "|vcon:" U2));
	/* the same key twice agreeing is fine */
	meta_ok("vcon:" U "|vcon:" U, U);
}
