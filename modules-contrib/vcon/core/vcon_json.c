#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "vcon_json.h"

#define VCON_BUF_FLUSH_AT 65536

void vcon_buf_init(vcon_buf *b, vcon_realloc_f r, vcon_free_f f)
{
	b->s = NULL;
	b->len = b->cap = 0;
	b->err = 0;
	b->fd = -1;
	b->realloc_f = r;
	b->free_f = f;
}

void vcon_buf_free(vcon_buf *b)
{
	if (b->s && b->free_f)
		b->free_f(b->s);
	b->s = NULL;
	b->len = b->cap = 0;
}

static int grow(vcon_buf *b, size_t need)
{
	size_t cap;
	char *p;

	if (b->err)
		return -1;
	if (need > (size_t)-1 - b->len - 1) {
		b->err = 1;
		return -1;
	}
	if (b->len + need + 1 <= b->cap)
		return 0;
	cap = b->cap ? b->cap : 256;
	while (cap < b->len + need + 1) {
		if (cap > (size_t)-1 / 2) {
			cap = b->len + need + 1;
			break;
		}
		cap *= 2;
	}
	p = b->realloc_f ? b->realloc_f(b->s, cap) : NULL;
	if (!p) {
		b->err = 1;
		return -1;
	}
	b->s = p;
	b->cap = cap;
	return 0;
}

int vcon_buf_raw(vcon_buf *b, const char *s, size_t n)
{
	if (grow(b, n) < 0)
		return -1;
	memcpy(b->s + b->len, s, n);
	b->len += n;
	b->s[b->len] = '\0';
	if (b->fd >= 0 && b->len >= VCON_BUF_FLUSH_AT)
		return vcon_buf_flush(b);
	return 0;
}

/*
 * Length of the valid UTF-8 sequence at s (at most n bytes), or 0 when the
 * bytes are not valid UTF-8: truncated, bad continuation, overlong form,
 * surrogate, or above U+10FFFF (RFC 3629 section 4).
 */
static size_t utf8_seq(const unsigned char *s, size_t n)
{
	unsigned char c = s[0];

	if (c < 0x80)
		return 1;
	if (c >= 0xc2 && c <= 0xdf)
		return n >= 2 && (s[1] & 0xc0) == 0x80 ? 2 : 0;
	if (c >= 0xe0 && c <= 0xef) {
		unsigned char lo = 0x80, hi = 0xbf;
		if (c == 0xe0) lo = 0xa0;          /* overlong */
		if (c == 0xed) hi = 0x9f;          /* surrogates */
		return n >= 3 && s[1] >= lo && s[1] <= hi && (s[2] & 0xc0) == 0x80 ? 3 : 0;
	}
	if (c >= 0xf0 && c <= 0xf4) {
		unsigned char lo = 0x80, hi = 0xbf;
		if (c == 0xf0) lo = 0x90;          /* overlong */
		if (c == 0xf4) hi = 0x8f;          /* above U+10FFFF */
		return n >= 4 && s[1] >= lo && s[1] <= hi && (s[2] & 0xc0) == 0x80
			&& (s[3] & 0xc0) == 0x80 ? 4 : 0;
	}
	return 0;
}

int vcon_json_valid(const char *str, size_t n)
{
	const unsigned char *s = (const unsigned char *)str;
	size_t i = 0, k;

	while (i < n) {
		if (s[i] == 0 || !(k = utf8_seq(s + i, n - i)))
			return 0;
		i += k;
	}
	return 1;
}

int vcon_json_str(vcon_buf *b, const char *str, size_t n)
{
	const unsigned char *s = (const unsigned char *)str;
	size_t i;

	if (b->err)
		return -1;
	/* validate first: a refused string leaves nothing half written */
	if (!vcon_json_valid(str, n)) {
		b->err = 1;
		return -1;
	}
	if (vcon_buf_raw(b, "\"", 1) < 0)
		return -1;
	for (i = 0; i < n; i++) {
		char esc[8];
		const char *e = NULL;
		switch (s[i]) {
		case '"':  e = "\\\""; break;
		case '\\': e = "\\\\"; break;
		case '\b': e = "\\b"; break;
		case '\f': e = "\\f"; break;
		case '\n': e = "\\n"; break;
		case '\r': e = "\\r"; break;
		case '\t': e = "\\t"; break;
		default:
			if (s[i] < 0x20) {
				snprintf(esc, sizeof esc, "\\u%04x", s[i]);
				e = esc;
			}
		}
		if (e ? vcon_buf_raw(b, e, strlen(e)) : vcon_buf_raw(b, (const char *)s + i, 1))
			return -1;
	}
	return vcon_buf_raw(b, "\"", 1);
}

/* Civil date from days since 1970-01-01 (H. Hinnant's algorithm). */
static void civil(long long z, int *y, unsigned *m, unsigned *d)
{
	long long era, yy;
	unsigned doe, yoe, doy, mp;

	z += 719468;
	era = (z >= 0 ? z : z - 146096) / 146097;
	doe = (unsigned)(z - era * 146097);
	yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	yy = (long long)yoe + era * 400;
	doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	mp = (5 * doy + 2) / 153;
	*d = doy - (153 * mp + 2) / 5 + 1;
	*m = mp < 10 ? mp + 3 : mp - 9;
	*y = (int)(yy + (*m <= 2));
}

int vcon_json_time(vcon_buf *b, long long ms)
{
	char out[40];
	long long secs, days, sod;
	int y, n;
	unsigned mo, d;

	if (ms < 0)
		ms = 0;
	secs = ms / 1000;
	days = secs / 86400;
	sod = secs % 86400;
	civil(days, &y, &mo, &d);
	n = snprintf(out, sizeof out, "\"%04d-%02u-%02uT%02lld:%02lld:%02lld.%03lldZ\"",
		y, mo, d, sod / 3600, sod / 60 % 60, sod % 60, ms % 1000);
	return vcon_buf_raw(b, out, (size_t)n);
}

int vcon_json_duration(vcon_buf *b, long long ms)
{
	char out[32];
	int n;
	long long frac;

	if (ms < 0)
		ms = 0;
	frac = ms % 1000;
	if (!frac)
		n = snprintf(out, sizeof out, "%lld", ms / 1000);
	else if (frac % 100 == 0)
		n = snprintf(out, sizeof out, "%lld.%01lld", ms / 1000, frac / 100);
	else if (frac % 10 == 0)
		n = snprintf(out, sizeof out, "%lld.%02lld", ms / 1000, frac / 10);
	else
		n = snprintf(out, sizeof out, "%lld.%03lld", ms / 1000, frac);
	return vcon_buf_raw(b, out, (size_t)n);
}

void vcon_buf_set_fd(vcon_buf *b, int fd)
{
	b->fd = fd;
}

int vcon_buf_flush(vcon_buf *b)
{
	size_t off = 0;

	if (b->err)
		return -1;
	if (b->fd < 0)
		return 0;
	while (off < b->len) {
		ssize_t n = write(b->fd, b->s + off, b->len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			b->err = 1;
			return -1;
		}
		off += (size_t)n;
	}
	b->len = 0;
	if (b->s)
		b->s[0] = '\0';
	return 0;
}
