/*
 * vcon module: reported media files.  See vcon_report.c.
 */
#ifndef VCON_REPORT_H
#define VCON_REPORT_H

#include <stddef.h>
#include "vcon_glue.h"

#define VCON_REPORT_ACCEPTED 0
#define VCON_REPORT_IGNORED  1

/* Record a finished media file against a call (takes the lock). */
int vcon_media_report(const char *uuid, const char *name, size_t name_len,
		unsigned long long start_ms, const char *tag, size_t tag_len);

/* "1797519603.900000" (epoch seconds, as rtpengine writes them) -> ms;
 * 0 when absent or malformed. */
unsigned long long vcon_parse_epoch(const char *s);

/* Constant-time comparison of a received token with the configured one. */
int vcon_token_ok(const str *token, const char *got);

#endif
