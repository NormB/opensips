#include <string.h>
#include "vcon_name.h"
#include "vcon_uuid.h"

static int lower_hex(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

int vcon_name_parse(const char *uuid, const char *name, size_t len, vcon_media_name *out)
{
	const char *p, *dot;
	size_t tlen, i;

	/* "<uuid>-" */
	if (len < VCON_UUID_STRLEN + 1 || memcmp(name, uuid, VCON_UUID_STRLEN) != 0
			|| name[VCON_UUID_STRLEN] != '-')
		return -1;
	p = name + VCON_UUID_STRLEN + 1;
	dot = memchr(p, '.', len - (size_t)(p - name));
	if (!dot)
		return -1;
	tlen = (size_t)(dot - p);

	/* "<type>": "mix" or exactly 8 lowercase hex digits */
	if (tlen == 3 && memcmp(p, "mix", 3) == 0) {
		out->mixed = 1;
	} else if (tlen == 8) {
		for (i = 0; i < 8; i++)
			if (!lower_hex(p[i]))
				return -1;
		out->mixed = 0;
	} else {
		return -1;
	}

	/* ".<fmt>" and nothing after it */
	if ((size_t)(dot - name) + 4 != len)
		return -1;
	if (memcmp(dot, ".wav", 4) == 0)
		out->fmt = VCON_FMT_WAV;
	else if (memcmp(dot, ".mp3", 4) == 0)
		out->fmt = VCON_FMT_MP3;
	else
		return -1;

	memcpy(out->type, p, tlen);
	out->type[tlen] = '\0';
	return 0;
}

int vcon_meta_uuid(const char *meta, size_t len, char out[VCON_UUID_STRLEN + 1])
{
	const char *p = meta, *end = meta + len;
	int found = 0;

	while (p < end) {
		const char *bar = memchr(p, '|', (size_t)(end - p));
		const char *item_end = bar ? bar : end;
		size_t ilen = (size_t)(item_end - p);

		if (ilen > 5 && memcmp(p, "vcon:", 5) == 0) {
			const char *v = p + 5;
			size_t vlen = ilen - 5;
			if (!vcon_uuid_valid(v, vlen))
				return -1;
			if (found && memcmp(out, v, VCON_UUID_STRLEN) != 0)
				return -1;    /* two different calls claimed */
			memcpy(out, v, VCON_UUID_STRLEN);
			out[VCON_UUID_STRLEN] = '\0';
			found = 1;
		} else if (ilen == 5 && memcmp(p, "vcon:", 5) == 0) {
			return -1;
		}
		p = bar ? bar + 1 : end;
	}
	return found ? 0 : -1;
}
