/*
 * Call record -> core-05 vCon (README sections 6 and 7).  Proxy-independent:
 * the glue fills a vcon_call from its dialog and the media the writer
 * checked, then calls vcon_build.  Strings are (pointer, length) and need not
 * be NUL terminated.
 */
#ifndef VCON_BUILD_H
#define VCON_BUILD_H
#include "vcon_json.h"
#include "vcon_name.h"
#include "vcon_hash.h"
#include "vcon_uuid.h"

typedef struct vcon_str {
	const char *s;
	size_t len;
} vcon_str;

/* One finished media file. */
typedef struct vcon_rec {
	int mixed;                        /* mixed output vs one SSRC */
	char type[9];                     /* "mix" or SSRC hex */
	int fmt;                          /* VCON_FMT_WAV / VCON_FMT_MP3 */
	vcon_str filename;
	unsigned long long start_ms;      /* stream start; 0 = use answer time */
	long long duration_ms;            /* -1 = unknown (omitted) */
	unsigned channels;                /* from the WAV header; 0 = unknown */
	int party;                        /* single stream: 0/1, -1 = unattributed */
	const char *url;                  /* full https URL, or NULL for inline */
	int fd;                           /* inline: open file */
	unsigned long long size;          /* inline: bytes */
	char hash[VCON_HASH_STRLEN + 1];
} vcon_rec;

typedef struct vcon_call {
	char uuid[VCON_UUID_LEN + 1];
	unsigned long long created_ms;
	vcon_str caller_uri, caller_name;
	vcon_str callee_uri, callee_name;
	vcon_str server_id;
	unsigned long long invite_ms, answer_ms, end_ms;  /* answer_ms 0 = never answered */
	int final_code;                   /* unanswered: final reply code */
	int canceled;                     /* unanswered: caller sent CANCEL */
	vcon_str session_id_hdr;          /* raw Session-ID header value */
	vcon_str call_id, from_tag, to_tag;
	int no_media;                     /* signaling only, by request */
	vcon_rec *recs;
	unsigned nrecs;
	const char *missing_reason;       /* answered call, media unusable */
	unsigned fields_dropped;          /* out: fields left out as invalid */
} vcon_call;

/* Returns 0, or -1 (invalid call record, I/O or allocation failure). */
int vcon_build(vcon_buf *b, vcon_call *c);

/* README 7.2 */
const char *vcon_disposition(int final_code, int canceled);
/* "+digits" (1..15) user part of a sip:/sips:/tel: URI.  0 or -1. */
int vcon_tel_from_uri(vcon_str uri, vcon_str *tel);
/* RFC 7989 "local[;remote=remote]".  local required; remote "" if absent or bad. */
int vcon_session_id_parse(vcon_str hdr, char local[33], char remote[33]);

#endif
