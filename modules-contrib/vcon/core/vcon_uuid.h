/*
 * vCon UUIDs per core-05 section 4.1.2: a version 7 layout whose rand_b is
 * the high 62 bits of SHA-1 of the host's FQHN, with version 8 and the
 * RFC 9562 variant.  The 12-bit rand_a is a caller-supplied sequence (see
 * README section 7.1), so formatting is a pure function and testable.
 */
#ifndef VCON_UUID_H
#define VCON_UUID_H
#include <stddef.h>

#define VCON_UUID_LEN 36

typedef struct vcon_uuid_host {
	unsigned long long rand_b;   /* high 62 bits of SHA-1(FQHN) */
} vcon_uuid_host;

/* Returns 0, or -1 for an empty name or one holding a NUL. */
int vcon_uuid_host_init(vcon_uuid_host *h, const char *fqhn, size_t len);
/* Writes 36 characters and a NUL into out. */
void vcon_uuid_format(const vcon_uuid_host *h, unsigned long long unix_ms,
		unsigned seq12, char out[VCON_UUID_LEN + 1]);
/* 1 when s is exactly a lowercase 8-4-4-4-12 hex UUID, else 0. */
int vcon_uuid_valid(const char *s, size_t len);

/*
 * RFC 9562 section 6.2 Method 1 sequencer for rand_a.  The caller keeps the
 * state in shared memory under a lock and supplies 12 random bits per call.
 * (unix_ms, seq) pairs come out strictly increasing even if the clock steps
 * backwards; a counter wrap within one millisecond advances the timestamp.
 */
typedef struct vcon_uuid_seq {
	unsigned long long last_ms;
	unsigned seq;
} vcon_uuid_seq;

void vcon_uuid_seq_init(vcon_uuid_seq *st);
void vcon_uuid_next(vcon_uuid_seq *st, unsigned long long now_ms, unsigned rand12,
		unsigned long long *ms, unsigned *seq);
#endif
