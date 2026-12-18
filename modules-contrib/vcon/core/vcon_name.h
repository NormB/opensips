/*
 * Media file names and the rtpengine metadata key (README section 5.2).
 * Both arrive from the network, so both are parsed strictly: a name is
 * accepted only if it is exactly the name this module asked for.
 */
#ifndef VCON_NAME_H
#define VCON_NAME_H
#include <stddef.h>

#define VCON_UUID_STRLEN 36
#define VCON_FMT_WAV 1
#define VCON_FMT_MP3 2

typedef struct vcon_media_name {
	int mixed;          /* 1 for "mix", 0 for an SSRC */
	char type[9];       /* "mix" or 8 lowercase hex digits */
	int fmt;            /* VCON_FMT_WAV or VCON_FMT_MP3 */
} vcon_media_name;

/*
 * Accept name (len bytes, not NUL terminated) only when it is exactly
 * "<uuid>-<type>.<fmt>" for the given call UUID.  Returns 0 or -1.
 */
int vcon_name_parse(const char *uuid, const char *name, size_t len, vcon_media_name *out);

/*
 * Extract the UUID of the "vcon" key from rtpengine metadata "k:v|k:v".
 * Returns 0 and writes a NUL-terminated UUID, or -1 when the key is absent,
 * malformed, or present twice with different values.
 */
int vcon_meta_uuid(const char *meta, size_t len, char out[VCON_UUID_STRLEN + 1]);

#endif
