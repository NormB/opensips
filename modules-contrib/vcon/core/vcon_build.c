/*
 * core-05 container builder.  README sections 6 and 7 are the specification;
 * the comments name the rule each block implements.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "vcon_b64.h"
#include "vcon_build.h"

#define LIT(b, s) vcon_buf_raw((b), (s), sizeof(s) - 1)

static const char status_missing[] = "missing";
static const char status_not_recorded[] = "not_recorded";
static const char reason_no_media[] = "no-media requested";

const char *vcon_disposition(int code, int canceled)
{
	switch (code) {
	case 486:
	case 600:
		return "busy";
	case 408:
	case 480:
		return "no-answer";
	case 487:
		/* a CANCEL from the caller ends the INVITE with 487 */
		return canceled ? "no-answer" : "failed";
	case 503:
		return "congestion";
	default:
		/* core-05 4.5.8: "failed" SHOULD be used when the reason is unknown */
		return "failed";
	}
}

int vcon_tel_from_uri(vcon_str uri, vcon_str *tel)
{
	const char *p = uri.s, *end = uri.s + uri.len, *u;
	size_t digits = 0;

	if (uri.len > 4 && !memcmp(p, "sip:", 4))
		p += 4;
	else if (uri.len > 5 && !memcmp(p, "sips:", 5))
		p += 5;
	else if (uri.len > 4 && !memcmp(p, "tel:", 4))
		p += 4;
	else
		return -1;
	if (p >= end || *p != '+')
		return -1;
	u = p++;
	while (p < end && *p >= '0' && *p <= '9') {
		p++;
		digits++;
	}
	/* E.164: at most 15 digits, and the user part must end there */
	if (digits == 0 || digits > 15)
		return -1;
	if (p < end && *p != '@' && *p != ';')
		return -1;
	tel->s = u;
	tel->len = (size_t)(p - u);
	return 0;
}

/* 32 hex digits starting at p (within end), copied lowercase into out. */
static int hex32(const char *p, const char *end, char out[33])
{
	int i;

	if (end - p < 32)
		return -1;
	for (i = 0; i < 32; i++) {
		char c = p[i];
		if (c >= 'A' && c <= 'F')
			c = (char)(c - 'A' + 'a');
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return -1;
		out[i] = c;
	}
	out[32] = '\0';
	return 0;
}

static const char *skip_ws(const char *p, const char *end)
{
	while (p < end && (*p == ' ' || *p == '\t'))
		p++;
	return p;
}

int vcon_session_id_parse(vcon_str hdr, char local[33], char remote[33])
{
	const char *p = hdr.s, *end = hdr.s + hdr.len;

	local[0] = remote[0] = '\0';
	p = skip_ws(p, end);
	if (hex32(p, end, local) < 0)
		return -1;
	p = skip_ws(p + 32, end);
	if (p == end)
		return 0;
	if (*p != ';') {
		local[0] = '\0';
		return -1;
	}
	p = skip_ws(p + 1, end);
	if (end - p >= 7 && !strncmp(p, "remote=", 7)) {
		const char *r = p + 7, *after;
		if (hex32(r, end, remote) == 0) {
			after = skip_ws(r + 32, end);
			if (after != end && *after != ';')
				remote[0] = '\0';
		}
	}
	return 0;
}

/* ---- writing helpers ---------------------------------------------------- */

typedef struct {
	vcon_buf *b;
	int first;      /* no member written yet in the current object */
} obj;

static void member(obj *o, const char *key)
{
	if (!o->first)
		LIT(o->b, ",");
	o->first = 0;
	vcon_json_str(o->b, key, strlen(key));
	LIT(o->b, ":");
}

/*
 * A string member from untrusted input: left out (and counted) when it is
 * not valid UTF-8 or holds a NUL, so one bad header does not cost the vCon.
 */
static int str_member(obj *o, vcon_call *c, const char *key, vcon_str v)
{
	if (!v.len)
		return 0;
	if (!vcon_json_valid(v.s, v.len)) {
		c->fields_dropped++;
		return 0;
	}
	member(o, key);
	vcon_json_str(o->b, v.s, v.len);
	return 1;
}

static void cstr_member(obj *o, const char *key, const char *v)
{
	member(o, key);
	vcon_json_str(o->b, v, strlen(v));
}

static void uint_member(obj *o, const char *key, unsigned long long v)
{
	char num[24];
	int n = snprintf(num, sizeof num, "%llu", v);

	member(o, key);
	vcon_buf_raw(o->b, num, (size_t)n);
}

static void time_member(obj *o, const char *key, unsigned long long ms)
{
	member(o, key);
	vcon_json_time(o->b, (long long)ms);
}

static void dur_member(obj *o, const char *key, long long ms)
{
	member(o, key);
	vcon_json_duration(o->b, ms);
}

static long long span(unsigned long long from, unsigned long long to)
{
	return to > from ? (long long)(to - from) : 0;
}

/* Party Object for a call party (README 7, party rules). */
static void party(vcon_buf *b, vcon_call *c, vcon_str uri, vcon_str name)
{
	obj o = { b, 1 };
	vcon_str tel;

	LIT(b, "{");
	if (uri.len && vcon_json_valid(uri.s, uri.len) && vcon_tel_from_uri(uri, &tel) == 0)
		str_member(&o, c, "tel", tel);
	str_member(&o, c, "sip", uri);
	/* core-05 4.4.7: validation SHOULD accompany name; the proxy verified nothing */
	if (str_member(&o, c, "name", name))
		cstr_member(&o, "validation", "none");
	LIT(b, "}");
}

/* sip-signaling extension fields on a Dialog Object. */
static void sip_fields(obj *o, vcon_call *c, int *dropped_once)
{
	unsigned before = c->fields_dropped;

	str_member(o, c, "sip_call_id", c->call_id);
	str_member(o, c, "sip_from_tag", c->from_tag);
	str_member(o, c, "sip_to_tag", c->to_tag);
	/* count each bad header once, however many dialogs repeat it */
	if (*dropped_once)
		c->fields_dropped = before;
	else if (c->fields_dropped != before)
		*dropped_once = 1;
}

/* Inline content streamed from the file, never held whole (README 8). */
static int inline_body(vcon_buf *b, const vcon_rec *r)
{
	unsigned char in[3 * 16384];
	char out[4 * 16384 + 1];
	unsigned long long off = 0;
	ssize_t n;
	size_t got;

	LIT(b, "\"");
	while (off < r->size) {
		size_t want = r->size - off < sizeof in ? (size_t)(r->size - off) : sizeof in;
		got = 0;
		while (got < want) {
			n = pread(r->fd, in + got, want - got, (off_t)(off + got));
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				return -1;     /* file shrank or failed: never a short body */
			got += (size_t)n;
		}
		/* every chunk but the last is a multiple of 3: no padding mid-body */
		vcon_buf_raw(b, out, vcon_b64url_encode(in, got, out, sizeof out));
		off += got;
	}
	LIT(b, "\"");
	return b->err ? -1 : 0;
}

static void rec_parties(obj *o, const vcon_rec *r)
{
	unsigned i;

	if (r->mixed) {
		member(o, "parties");
		if (r->channels <= 1) {
			LIT(o->b, "[0,1]");
		} else {
			/* core-05 4.5.4: one entry per channel; the mapping is not
			 * observable, so every channel is "potentially 0 and 1" */
			LIT(o->b, "[");
			for (i = 0; i < r->channels; i++)
				i ? LIT(o->b, ",[0,1]") : LIT(o->b, "[0,1]");
			LIT(o->b, "]");
		}
	} else if (r->party == 0 || r->party == 1) {
		uint_member(o, "parties", (unsigned)r->party);
	}
}

static int recording_dialog(vcon_buf *b, vcon_call *c, const vcon_rec *r, int *dropped_once)
{
	obj o = { b, 1 };

	LIT(b, "{");
	cstr_member(&o, "type", "recording");
	time_member(&o, "start", r->start_ms ? r->start_ms : c->answer_ms);
	if (r->duration_ms >= 0)
		dur_member(&o, "duration", r->duration_ms);
	rec_parties(&o, r);
	cstr_member(&o, "mediatype", r->fmt == VCON_FMT_MP3 ? "audio/x-mp3" : "audio/x-wav");
	str_member(&o, c, "filename", r->filename);
	if (r->url) {
		member(&o, "url");
		vcon_json_str(b, r->url, strlen(r->url));
	} else {
		cstr_member(&o, "encoding", "base64url");
		member(&o, "body");
		if (inline_body(b, r) < 0)
			return -1;
	}
	cstr_member(&o, "content_hash", r->hash);
	sip_fields(&o, c, dropped_once);
	LIT(b, "}");
	return 0;
}

/* README 6: an answered call whose media is absent, or not requested. */
static void placeholder_dialog(vcon_buf *b, vcon_call *c, int *dropped_once)
{
	obj o = { b, 1 };

	LIT(b, "{");
	cstr_member(&o, "type", "recording");
	time_member(&o, "start", c->answer_ms);
	dur_member(&o, "duration", span(c->answer_ms, c->end_ms));
	member(&o, "parties");
	LIT(b, "[0,1]");
	sip_fields(&o, c, dropped_once);
	LIT(b, "}");
}

static void incomplete_dialog(vcon_buf *b, vcon_call *c, int *dropped_once)
{
	obj o = { b, 1 };

	LIT(b, "{");
	cstr_member(&o, "type", "incomplete");
	time_member(&o, "start", c->invite_ms);
	dur_member(&o, "duration", span(c->invite_ms, c->end_ms));
	uint_member(&o, "parties", 0);       /* core-05 4.5.4: the caller only */
	cstr_member(&o, "disposition", vcon_disposition(c->final_code, c->canceled));
	sip_fields(&o, c, dropped_once);
	LIT(b, "}");
}

static void media_status_attachment(vcon_buf *b, vcon_call *c, const char *status,
		const char *reason)
{
	obj o = { b, 1 }, body = { b, 1 };

	LIT(b, "{");
	cstr_member(&o, "purpose", "media_status");
	time_member(&o, "start", c->created_ms);
	uint_member(&o, "party", 2);
	uint_member(&o, "session", 0);
	cstr_member(&o, "mediatype", "application/json");
	cstr_member(&o, "encoding", "json");
	member(&o, "body");
	LIT(b, "{");
	cstr_member(&body, "status", status);
	cstr_member(&body, "reason", reason);
	LIT(b, "}}");
}

int vcon_build(vcon_buf *b, vcon_call *c)
{
	obj top = { b, 1 }, sess = { b, 1 }, rec = { b, 1 };
	char loc[33], rem[33];
	unsigned i, ndialog;
	int answered = c->answer_ms != 0, dropped_once = 0;
	const char *status = NULL, *reason = NULL;

	if (!vcon_uuid_valid(c->uuid, strlen(c->uuid)) || !c->created_ms)
		return -1;

	/* which dialogs, and whether a media_status attachment is needed */
	if (!answered) {
		ndialog = 1;
	} else if (c->no_media) {
		ndialog = 1;
		status = status_not_recorded;
		reason = reason_no_media;
	} else if (c->missing_reason || !c->nrecs) {
		ndialog = 1;
		status = status_missing;
		reason = c->missing_reason ? c->missing_reason : "no media file was reported";
	} else {
		ndialog = c->nrecs;
	}

	LIT(b, "{");
	cstr_member(&top, "vcon", "0.5.0");
	cstr_member(&top, "uuid", c->uuid);
	time_member(&top, "created_at", c->created_ms);
	member(&top, "extensions");
	LIT(b, "[\"sip-signaling\"]");

	member(&top, "parties");
	LIT(b, "[");
	party(b, c, c->caller_uri, c->caller_name);
	LIT(b, ",");
	party(b, c, c->callee_uri, c->callee_name);
	LIT(b, ",");
	LIT(b, "{");
	cstr_member(&rec, "type", "organization");
	str_member(&rec, c, "name", c->server_id);
	LIT(b, "}]");

	member(&top, "sessions");
	LIT(b, "[{");
	time_member(&sess, "start", c->invite_ms);
	dur_member(&sess, "duration", span(c->invite_ms, c->end_ms));
	member(&sess, "parties");
	LIT(b, "[0,1]");
	if (c->session_id_hdr.len && vcon_session_id_parse(c->session_id_hdr, loc, rem) == 0) {
		obj sid = { b, 1 };
		member(&sess, "session_id");
		LIT(b, "{");
		cstr_member(&sid, "local", loc);
		if (rem[0])
			cstr_member(&sid, "remote", rem);
		LIT(b, "}");
	}
	member(&sess, "dialog");
	LIT(b, "[");
	for (i = 0; i < ndialog; i++) {
		char num[16];
		int n = snprintf(num, sizeof num, i ? ",%u" : "%u", i);
		vcon_buf_raw(b, num, (size_t)n);
	}
	LIT(b, "]}]");

	member(&top, "dialog");
	LIT(b, "[");
	if (!answered) {
		incomplete_dialog(b, c, &dropped_once);
	} else if (status) {
		placeholder_dialog(b, c, &dropped_once);
	} else {
		for (i = 0; i < c->nrecs; i++) {
			if (i)
				LIT(b, ",");
			if (recording_dialog(b, c, &c->recs[i], &dropped_once) < 0)
				return -1;
		}
	}
	LIT(b, "]");

	if (status) {
		member(&top, "attachments");
		LIT(b, "[");
		media_status_attachment(b, c, status, reason);
		LIT(b, "]");
	}
	LIT(b, "}");
	return b->err ? -1 : 0;
}
