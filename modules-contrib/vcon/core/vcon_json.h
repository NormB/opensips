/*
 * Minimal JSON writer for the vcon core.  Proxy-independent: the caller
 * supplies the allocator (pkg/shm in a proxy, libc in tests).
 *
 * Strings are refused, not repaired, when they hold an embedded NUL or
 * invalid UTF-8: a vCon must not carry a value a consumer would read
 * differently from what the wire held.
 */
#ifndef VCON_JSON_H
#define VCON_JSON_H
#include <stddef.h>

typedef void *(*vcon_realloc_f)(void *p, size_t n);
typedef void (*vcon_free_f)(void *p);

typedef struct vcon_buf {
	char *s;
	size_t len, cap;
	int err;               /* sticky: set on the first failure */
	int fd;                /* >= 0: flush to this file as the buffer fills */
	vcon_realloc_f realloc_f;
	vcon_free_f free_f;
} vcon_buf;

void vcon_buf_init(vcon_buf *b, vcon_realloc_f r, vcon_free_f f);
void vcon_buf_free(vcon_buf *b);
/* Stream mode: write to fd whenever the buffer passes 64 KiB. */
void vcon_buf_set_fd(vcon_buf *b, int fd);
/* Write out whatever is buffered (stream mode).  Returns 0 or -1. */
int vcon_buf_flush(vcon_buf *b);
/* Append n raw bytes.  Returns 0, or -1 (and sets err). */
int vcon_buf_raw(vcon_buf *b, const char *s, size_t n);
/* 1 when s (n bytes) is valid UTF-8 without NUL, so vcon_json_str accepts it. */
int vcon_json_valid(const char *s, size_t n);
/* Append a quoted, escaped JSON string of n bytes. */
int vcon_json_str(vcon_buf *b, const char *s, size_t n);
/* Append a quoted RFC 3339 UTC time with milliseconds. */
int vcon_json_time(vcon_buf *b, long long epoch_ms);
/* Append a duration in seconds as the shortest exact decimal of ms. */
int vcon_json_duration(vcon_buf *b, long long ms);

#endif
