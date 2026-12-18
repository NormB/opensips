/*
 * Container builder tests.  C-level checks for the helpers, then one vCon
 * per scenario written to test/out/<name>.vcon for check_vcon.py, which
 * validates each against the core-05 schema and the README section 6/7
 * rules.
 */
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "check.h"
#include "../vcon_build.h"

#define S(x) ((vcon_str){ (x), sizeof(x) - 1 })
#define UUID "01a28484-69fb-8000-826e-31e807de07dc"
#define T0 1797519600000ULL        /* 2026-12-17T15:00:00.000Z */

static void *t_realloc(void *p, size_t n) { return realloc(p, n); }
static void t_free(void *p) { free(p); }

static void base_call(vcon_call *c)
{
	memset(c, 0, sizeof *c);
	memcpy(c->uuid, UUID, sizeof UUID);
	c->created_ms = T0 + 125000;
	c->caller_uri = S("sip:+15551230001@example.com");
	c->caller_name = S("Alice \"A\" \\ Smith");
	c->callee_uri = S("sip:bob@example.com");
	c->server_id = S("proxy-1.example.com");
	c->invite_ms = T0;
	c->answer_ms = T0 + 4000;
	c->end_ms = T0 + 64000;
	c->session_id_hdr = S("ab30317f1a784dc48ff824d0d3715d86;remote=47755a9de7794ba387653f2099600ef2");
	c->call_id = S("a84b4c76e66710@pc33.example.com");
	c->from_tag = S("1928301774");
	c->to_tag = S("a6c85cf");
}

/* Build c and write it to test/out/<name>.vcon (memory buffer mode). */
static void emit(const char *name, vcon_call *c)
{
	vcon_buf b;
	char path[256];
	FILE *f;

	vcon_buf_init(&b, t_realloc, t_free);
	CHECK(vcon_build(&b, c) == 0);
	CHECK(b.err == 0);
	snprintf(path, sizeof path, "out/%s.vcon", name);
	f = fopen(path, "wb");
	if (f) {
		fwrite(b.s, 1, b.len, f);
		fclose(f);
	}
	vcon_buf_free(&b);
}

static int tmpfile_with(const char *data, size_t n)
{
	char path[] = "/tmp/vcon-build-test-XXXXXX";
	int fd = mkstemp(path);
	if (write(fd, data, n) != (ssize_t)n)
		return -1;
	unlink(path);
	return fd;
}

void test_build(void)
{
	vcon_call c;
	vcon_rec r[2];
	char loc[33], rem[33];
	vcon_str tel;

	mkdir("out", 0755);

	/* disposition mapping (README 7.2) */
	CHECK_STR(vcon_disposition(486, 0), "busy");
	CHECK_STR(vcon_disposition(600, 0), "busy");
	CHECK_STR(vcon_disposition(408, 0), "no-answer");
	CHECK_STR(vcon_disposition(480, 0), "no-answer");
	CHECK_STR(vcon_disposition(487, 1), "no-answer");
	CHECK_STR(vcon_disposition(487, 0), "failed");
	CHECK_STR(vcon_disposition(503, 0), "congestion");
	CHECK_STR(vcon_disposition(404, 0), "failed");
	CHECK_STR(vcon_disposition(0, 0), "failed");

	/* tel from an E.164 user part only */
	CHECK(vcon_tel_from_uri(S("sip:+15551230001@example.com"), &tel) == 0);
	CHECK_MEM(tel.s, tel.len, "+15551230001", 12);
	CHECK(vcon_tel_from_uri(S("sips:+44207@example.com;user=phone"), &tel) == 0);
	CHECK_MEM(tel.s, tel.len, "+44207", 6);
	CHECK(vcon_tel_from_uri(S("tel:+15551230001"), &tel) == 0);
	CHECK_MEM(tel.s, tel.len, "+15551230001", 12);
	CHECK(vcon_tel_from_uri(S("sip:bob@example.com"), &tel) == -1);
	CHECK(vcon_tel_from_uri(S("sip:15551230001@example.com"), &tel) == -1);   /* no '+' */
	CHECK(vcon_tel_from_uri(S("sip:+@example.com"), &tel) == -1);
	CHECK(vcon_tel_from_uri(S("sip:+1555x@example.com"), &tel) == -1);
	CHECK(vcon_tel_from_uri(S("sip:+1234567890123456@example.com"), &tel) == -1); /* > 15 digits */
	CHECK(vcon_tel_from_uri(S(""), &tel) == -1);

	/* RFC 7989 Session-ID */
	CHECK(vcon_session_id_parse(S("ab30317f1a784dc48ff824d0d3715d86;remote=47755a9de7794ba387653f2099600ef2"), loc, rem) == 0);
	CHECK_STR(loc, "ab30317f1a784dc48ff824d0d3715d86");
	CHECK_STR(rem, "47755a9de7794ba387653f2099600ef2");
	CHECK(vcon_session_id_parse(S("ab30317f1a784dc48ff824d0d3715d86"), loc, rem) == 0);
	CHECK_STR(rem, "");
	CHECK(vcon_session_id_parse(S("AB30317F1A784DC48FF824D0D3715D86"), loc, rem) == 0); /* case-insensitive, emitted lowercase */
	CHECK_STR(loc, "ab30317f1a784dc48ff824d0d3715d86");
	CHECK(vcon_session_id_parse(S(" ab30317f1a784dc48ff824d0d3715d86 ; remote=47755a9de7794ba387653f2099600ef2"), loc, rem) == 0);
	CHECK(vcon_session_id_parse(S("ab30317f"), loc, rem) == -1);
	CHECK(vcon_session_id_parse(S("ab30317f1a784dc48ff824d0d3715d8g"), loc, rem) == -1);
	CHECK(vcon_session_id_parse(S(""), loc, rem) == -1);
	CHECK(vcon_session_id_parse(S("ab30317f1a784dc48ff824d0d3715d86;remote=xyz"), loc, rem) == 0);
	CHECK_STR(rem, "");   /* bad remote dropped, local kept */

	/* scenario: answered, mixed mono WAV by URL */
	base_call(&c);
	memset(r, 0, sizeof r);
	r[0].mixed = 1; strcpy(r[0].type, "mix"); r[0].fmt = VCON_FMT_WAV;
	r[0].filename = S(UUID "-mix.wav");
	r[0].start_ms = T0 + 3900; r[0].duration_ms = 60100; r[0].channels = 1; r[0].party = -1;
	r[0].url = "https://media.example.com/rec/" UUID "-mix.wav";
	r[0].fd = -1;
	strcpy(r[0].hash, "sha512-w9AaQ5TMYfKEfPBt5NhJl0RBSCIszZal8XXoU29cFkJrQVOi9Qne9ELGBRyg0I5zpqayhuIakmv2RBRqXClmDA");
	c.recs = r; c.nrecs = 1;
	emit("answered_url", &c);

	/* scenario: mixed with 2 channels (mix-method=channels) */
	r[0].channels = 2;
	emit("answered_channels", &c);
	r[0].channels = 1;

	/* scenario: inline media (content with every byte value) */
	{
		char data[300];
		int i;
		for (i = 0; i < 300; i++)
			data[i] = (char)i;
		base_call(&c);
		r[0].url = NULL;
		r[0].fd = tmpfile_with(data, sizeof data);
		r[0].size = sizeof data;
		strcpy(r[0].hash, "sha512-placeholderplaceholderplaceholderplaceholderplaceholderplaceholderplaceh");
		c.recs = r; c.nrecs = 1;
		emit("answered_inline", &c);
		close(r[0].fd);
	}

	/* scenario: per-stream (single) files: one attributed, one not */
	base_call(&c);
	memset(r, 0, sizeof r);
	r[0].mixed = 0; strcpy(r[0].type, "0a1b2c3d"); r[0].fmt = VCON_FMT_WAV;
	r[0].filename = S(UUID "-0a1b2c3d.wav"); r[0].start_ms = T0 + 4000;
	r[0].duration_ms = 60000; r[0].channels = 1; r[0].party = 0; r[0].fd = -1;
	r[0].url = "https://media.example.com/rec/" UUID "-0a1b2c3d.wav";
	strcpy(r[0].hash, "sha512-AAAA");
	r[1] = r[0];
	strcpy(r[1].type, "deadbeef"); r[1].filename = S(UUID "-deadbeef.mp3");
	r[1].fmt = VCON_FMT_MP3; r[1].party = -1; r[1].duration_ms = -1;
	r[1].url = "https://media.example.com/rec/" UUID "-deadbeef.mp3";
	c.recs = r; c.nrecs = 2;
	emit("answered_single", &c);

	/* scenario: answered, media missing */
	base_call(&c);
	c.missing_reason = "media did not arrive within media_wait (120 s)";
	emit("answered_missing", &c);

	/* scenario: answered, no-media requested */
	base_call(&c);
	c.no_media = 1;
	emit("answered_no_media", &c);

	/* scenario: failed, busy */
	base_call(&c);
	c.answer_ms = 0; c.end_ms = T0 + 2500; c.final_code = 486;
	c.to_tag = S("");
	emit("failed_busy", &c);

	/* scenario: hostile and invalid identity fields: dropped, not fatal */
	base_call(&c);
	c.caller_name = (vcon_str){ "Bad\xff\xfeName", 9 };
	c.callee_uri = (vcon_str){ "sip:bob@example.com\0evil", 24 };
	c.callee_name = S("Bob\r\nInjected: header");
	c.session_id_hdr = S("not-a-session-id");
	c.call_id = (vcon_str){ "id\xc0\xaf", 4 };
	c.no_media = 1;
	c.fields_dropped = 0;
	emit("hostile_fields", &c);
	CHECK(c.fields_dropped == 3);   /* caller name, callee uri, call-id */

	/* the uuid and created_at are mandatory: an empty uuid is refused */
	{
		vcon_buf b;
		base_call(&c);
		c.uuid[0] = '\0';
		vcon_buf_init(&b, t_realloc, t_free);
		CHECK(vcon_build(&b, &c) == -1);
		vcon_buf_free(&b);
	}

	/* streaming to an fd: large inline body never held whole in memory */
	{
		char path[] = "out/stream_inline.XXXXXX";
		int out = mkstemp(path), in;
		size_t n = 3 * 1024 * 1024 + 1, i;
		char *data = malloc(n);
		vcon_buf b;
		struct stat st;

		for (i = 0; i < n; i++)
			data[i] = (char)(i * 7);
		in = tmpfile_with(data, n);
		base_call(&c);
		memset(r, 0, sizeof r);
		r[0].mixed = 1; strcpy(r[0].type, "mix"); r[0].fmt = VCON_FMT_WAV;
		r[0].filename = S(UUID "-mix.wav"); r[0].channels = 1; r[0].party = -1;
		r[0].start_ms = T0 + 4000; r[0].duration_ms = 1000; r[0].fd = in; r[0].size = n;
		strcpy(r[0].hash, "sha512-AAAA");
		c.recs = r; c.nrecs = 1;
		vcon_buf_init(&b, t_realloc, t_free);
		vcon_buf_set_fd(&b, out);
		CHECK(vcon_build(&b, &c) == 0);
		CHECK(vcon_buf_flush(&b) == 0);
		CHECK(b.cap <= 256 * 1024);          /* bounded buffer */
		CHECK(fstat(out, &st) == 0 && (size_t)st.st_size > n * 4 / 3);
		vcon_buf_free(&b);
		close(in);
		close(out);
		CHECK(rename(path, "out/stream_inline.vcon") == 0);
		free(data);
	}
}
