#include "vcon_b64.h"

static const char b64url[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t vcon_b64url_len(size_t n)
{
	/* 4 chars per full 3-byte group, then 2 or 3 for a 1- or 2-byte tail */
	return (n / 3) * 4 + (n % 3 ? n % 3 + 1 : 0);
}

size_t vcon_b64url_encode(const unsigned char *in, size_t n, char *out, size_t cap)
{
	size_t len, i, o = 0;

	if (n > ((size_t)-1 / 4) * 3 - 3)
		return (size_t)-1;
	len = vcon_b64url_len(n);
	if (cap == 0 || len > cap - 1)
		return (size_t)-1;

	for (i = 0; i + 3 <= n; i += 3) {
		unsigned long v = (unsigned long)in[i] << 16 | (unsigned long)in[i + 1] << 8 | in[i + 2];
		out[o++] = b64url[v >> 18 & 63];
		out[o++] = b64url[v >> 12 & 63];
		out[o++] = b64url[v >> 6 & 63];
		out[o++] = b64url[v & 63];
	}
	if (n - i == 1) {
		unsigned long v = (unsigned long)in[i] << 16;
		out[o++] = b64url[v >> 18 & 63];
		out[o++] = b64url[v >> 12 & 63];
	} else if (n - i == 2) {
		unsigned long v = (unsigned long)in[i] << 16 | (unsigned long)in[i + 1] << 8;
		out[o++] = b64url[v >> 18 & 63];
		out[o++] = b64url[v >> 12 & 63];
		out[o++] = b64url[v >> 6 & 63];
	}
	out[o] = '\0';
	return o;
}

static int b64url_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '-')
		return 62;
	if (c == '_')
		return 63;
	return -1;
}

size_t vcon_b64url_decode(const char *in, size_t n, unsigned char *out, size_t cap)
{
	size_t i, o = 0, want;
	unsigned int acc = 0;
	int bits = 0, v;

	if (n % 4 == 1)
		return (size_t)-1;
	want = n / 4 * 3 + (n % 4 ? n % 4 - 1 : 0);
	if (want > cap)
		return (size_t)-1;
	for (i = 0; i < n; i++) {
		v = b64url_val((unsigned char)in[i]);
		if (v < 0)
			return (size_t)-1;
		acc = (acc << 6) | (unsigned int)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[o++] = (unsigned char)(acc >> bits);
			acc &= (1u << bits) - 1;
		}
	}
	if (acc != 0)   /* leftover bits must be zero */
		return (size_t)-1;
	return o;
}
