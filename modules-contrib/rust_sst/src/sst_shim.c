/*
 * sst_shim.c - the C side of rust_sst: dialog cell fields, the dialog
 * lifetime, and the header edits (as lumps) that need core macros and
 * structures the Rust bindings do not carry. The header helpers are the
 * ones of the sst module (modules/sst/sst_handlers.c).
 */

#include <string.h>
#include <time.h>

#include "sr_module.h"
#include "data_lump.h"
#include "mem/mem.h"
#include "parser/msg_parser.h"
#include "parser/parse_cseq.h"
#include "parser/parse_supported.h"
#include "modules/dialog/dlg_hash.h"

/* The dialog's identity, lifetime and start time. */
int rust_sst_dlg_ids(void *dlg_ptr, unsigned int *h_entry, unsigned int *h_id,
		unsigned int *lifetime, unsigned int *start_ts)
{
	struct dlg_cell *d = (struct dlg_cell *)dlg_ptr;

	if (!d)
		return -1;
	if (h_entry)
		*h_entry = d->h_entry;
	if (h_id)
		*h_id = d->h_id;
	if (lifetime)
		*lifetime = d->lifetime;
	if (start_ts)
		*start_ts = d->start_ts;
	return 0;
}

/* Set when the dialog expires, as the sst module does. */
void rust_sst_set_lifetime(void *dlg_ptr, unsigned int value)
{
	struct dlg_cell *d = (struct dlg_cell *)dlg_ptr;

	if (!d)
		return;
	d->lifetime = value;
	d->lifetime_dirty = 1;
}

long long rust_sst_now_unix(void)
{
	return (long long)time(NULL);
}

/* The dialog module's default_timeout, or 12 hours. */
unsigned int rust_sst_dlg_default_timeout(void)
{
	int *p = (int *)find_param_export("dialog", "default_timeout", INT_PARAM);

	return (p && *p > 0) ? (unsigned int)*p : 12 * 3600;
}

/* 1 if the CSeq method of the message is INVITE or UPDATE. */
int rust_sst_cseq_refreshable(struct sip_msg *msg)
{
	if (!msg->cseq && (parse_headers(msg, HDR_CSEQ_F, 0) == -1 || !msg->cseq))
		return 0;
	return get_cseq(msg)->method_id == METHOD_INVITE ||
		get_cseq(msg)->method_id == METHOD_UPDATE;
}

/* Append a header line (with CRLF) at the end of the headers: 1, or -1. */
int rust_sst_append_hf(struct sip_msg *msg, const char *hdr, int len)
{
	struct lump *anchor;
	char *s;

	if (len <= 0 || parse_headers(msg, HDR_EOH_F, 0) == -1)
		return -1;
	anchor = anchor_lump(msg, msg->unparsed - msg->buf, 0);
	if (!anchor)
		return -1;
	s = pkg_malloc(len);
	if (!s)
		return -1;
	memcpy(s, hdr, len);
	if (!insert_new_lump_before(anchor, s, len, 0)) {
		pkg_free(s);
		return -1;
	}
	return 1;
}

/* Remove every Min-SE header; returns how many. */
int rust_sst_remove_min_se(struct sip_msg *msg)
{
	struct hdr_field *hf;
	int cnt = 0;

	if (parse_headers(msg, HDR_EOH_F, 0) == -1)
		return -1;
	for (hf = msg->min_se; hf; hf = hf->sibling) {
		if (!del_lump(msg, hf->name.s - msg->buf, hf->len, 0))
			return -1;
		cnt++;
	}
	return cnt;
}

/* Make sure "timer" is in Require: add it to the first Require header,
 * or add a Require header. 1 when added, 0 when already there, -1. */
int rust_sst_require_timer(struct sip_msg *msg)
{
	static const char ext[] = ", timer";
	struct hdr_field *require, *hf;
	struct lump *anchor;
	unsigned int mask;
	char *s;

	if (parse_headers(msg, HDR_EOH_F, 0) == -1)
		return -1;
	require = get_header_by_static_name(msg, "Require");
	if (!require)
		return rust_sst_append_hf(msg, "Require: timer\r\n", 16);
	for (hf = require; hf; hf = hf->sibling) {
		parse_supported_body(&hf->body, &mask);
		if (mask & F_SUPPORTED_TIMER)
			return 0;
	}
	anchor = anchor_lump(msg, require->body.s + require->body.len - msg->buf, 0);
	if (!anchor)
		return -1;
	s = pkg_malloc(sizeof(ext) - 1);
	if (!s)
		return -1;
	memcpy(s, ext, sizeof(ext) - 1);
	if (!insert_new_lump_before(anchor, s, sizeof(ext) - 1, 0)) {
		pkg_free(s);
		return -1;
	}
	return 1;
}
