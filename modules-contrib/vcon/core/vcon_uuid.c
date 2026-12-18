#include <string.h>
#include <openssl/sha.h>
#include "vcon_uuid.h"

int vcon_uuid_host_init(vcon_uuid_host *h, const char *fqhn, size_t len)
{
	unsigned char md[SHA_DIGEST_LENGTH];
	unsigned long long v = 0;
	int i;

	if (len == 0 || memchr(fqhn, '\0', len))
		return -1;
	SHA1((const unsigned char *)fqhn, len, md);
	for (i = 0; i < 8; i++)
		v = v << 8 | md[i];
	h->rand_b = v >> 2;   /* high 62 bits */
	return 0;
}

void vcon_uuid_format(const vcon_uuid_host *h, unsigned long long unix_ms,
		unsigned seq12, char out[VCON_UUID_LEN + 1])
{
	static const char hex[] = "0123456789abcdef";
	unsigned char u[16];
	unsigned long long lo;
	int i, o = 0;

	unix_ms &= 0xffffffffffffULL;
	for (i = 0; i < 6; i++)
		u[i] = (unsigned char)(unix_ms >> (40 - 8 * i));
	u[6] = (unsigned char)(0x80 | (seq12 >> 8 & 0x0f));   /* version 8 */
	u[7] = (unsigned char)(seq12 & 0xff);
	lo = 2ULL << 62 | (h->rand_b & 0x3fffffffffffffffULL); /* variant 10 */
	for (i = 0; i < 8; i++)
		u[8 + i] = (unsigned char)(lo >> (56 - 8 * i));

	for (i = 0; i < 16; i++) {
		if (i == 4 || i == 6 || i == 8 || i == 10)
			out[o++] = '-';
		out[o++] = hex[u[i] >> 4];
		out[o++] = hex[u[i] & 15];
	}
	out[o] = '\0';
}

int vcon_uuid_valid(const char *s, size_t len)
{
	size_t i;

	if (len != VCON_UUID_LEN)
		return 0;
	for (i = 0; i < len; i++) {
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (s[i] != '-')
				return 0;
		} else if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) {
			return 0;
		}
	}
	return 1;
}

void vcon_uuid_seq_init(vcon_uuid_seq *st)
{
	st->last_ms = 0;
	st->seq = 0;
}

void vcon_uuid_next(vcon_uuid_seq *st, unsigned long long now_ms, unsigned rand12,
		unsigned long long *ms, unsigned *seq)
{
	if (now_ms > st->last_ms) {
		/* new millisecond: random seed, top bit clear to leave rollover room */
		st->last_ms = now_ms;
		st->seq = rand12 & 0x7ff;
	} else if (++st->seq > 0xfff) {
		/* wrapped within one millisecond (or the clock went back): borrow
		 * the next millisecond rather than repeat a value */
		st->last_ms++;
		st->seq = rand12 & 0x7ff;
	}
	*ms = st->last_ms;
	*seq = st->seq;
}
