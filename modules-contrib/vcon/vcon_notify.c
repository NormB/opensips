/*
 * vcon module: media completion (README sections 5.2 and 5.4).
 *
 * Two ways in, one rule set: the httpd receiver for rtpengine-recording's
 * notify-uri, and MI vcon_media for any other recorder.  Both end in
 * vcon_media_report(), which only records the file against the call; the
 * writer process does the reading and hashing.
 */
#include <stdlib.h>
#include <string.h>
#include <microhttpd.h>

#include "../../dprint.h"
#include "../../sr_module.h"
#include "../../ip_addr.h"
#include "../../mi/mi.h"
#include "../../modules/httpd/httpd_load.h"
#include "core/vcon_name.h"
#include "core/vcon_uuid.h"
#include "shared/vcon_report.h"
#include "vcon_notify.h"

static str notify_token;

/* every answer carries a body, so httpd never asks for more */
static ssize_t notify_flush(void *cls, uint64_t pos, char *buf, size_t max)
{
	(void)cls; (void)pos; (void)buf; (void)max;
	return -1;
}

static int answer(str *buffer, str *page, int code, const char *text)
{
	size_t n = strlen(text);

	if (n > (size_t)buffer->len)
		n = (size_t)buffer->len;
	memcpy(buffer->s, text, n);
	page->s = buffer->s;
	page->len = (int)n;
	return code;
}

static int notify_handler(void *cls, void *connection, const char *url,
		const char *method, const char *version, const char *upload_data,
		size_t upload_data_size, void **con_cls, str *buffer, str *page,
		union sockaddr_union *cl_socket)
{
	struct MHD_Connection *c = connection;
	const char *meta, *name, *start, *tag;
	char uuid[VCON_UUID_STRLEN + 1];

	(void)cls; (void)url; (void)method; (void)version; (void)upload_data;
	(void)upload_data_size; (void)con_cls; (void)cl_socket;
	if (!vcon_token_ok(&notify_token, MHD_lookup_connection_value(c, MHD_GET_ARGUMENT_KIND, "token"))) {
		vcon_stat_add(VCON_ST_NOTIFY_REJECTED, 1);
		return answer(buffer, page, MHD_HTTP_FORBIDDEN, "forbidden\n");
	}
	meta = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Recording-Call-Metadata");
	name = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Recording-File-Name");
	start = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Recording-Stream-Start-Time");
	tag = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Recording-Tag");

	/* anything unusable is answered 200: rtpengine retries every other
	 * code, and a malformed notice can never succeed (README 5.2) */
	if (!meta || !name || vcon_meta_uuid(meta, strlen(meta), uuid) < 0) {
		vcon_stat_add(VCON_ST_NOTIFY_IGNORED, 1);
		return answer(buffer, page, MHD_HTTP_OK, "ignored\n");
	}
	if (vcon_media_report(uuid, name, strlen(name), vcon_parse_epoch(start),
			tag, tag ? strlen(tag) : 0) != VCON_REPORT_ACCEPTED)
		return answer(buffer, page, MHD_HTTP_OK, "ignored\n");
	return answer(buffer, page, MHD_HTTP_OK, "accepted\n");
}

int vcon_notify_init(const str *token, const str *root)
{
	static str root_copy;
	httpd_api_t httpd;

	notify_token = *token;
	if (load_httpd_api(&httpd) < 0) {
		LM_ERR("notify_token needs the httpd module (load httpd.so before vcon)\n");
		return -1;
	}
	root_copy = *root;
	if (httpd.register_httpdcb("vcon", &root_copy, notify_handler, notify_flush,
			HTTPD_TEXT_PLAIN_TYPE, NULL) < 0) {
		LM_ERR("cannot register the /%.*s receiver on httpd\n", root->len, root->s);
		return -1;
	}
	return 0;
}

/* MI vcon_media(uuid, file[, start_time][, tag]) */
mi_response_t *mi_vcon_media(const mi_params_t *params, struct mi_handler *h)
{
	str uuid, file, start = {0, 0}, tag = {0, 0};
	char u[VCON_UUID_STRLEN + 1], st[32];

	(void)h;
	if (get_mi_string_param(params, "uuid", &uuid.s, &uuid.len) < 0
			|| get_mi_string_param(params, "file", &file.s, &file.len) < 0)
		return init_mi_param_error();
	try_get_mi_string_param(params, "start_time", &start.s, &start.len);
	try_get_mi_string_param(params, "tag", &tag.s, &tag.len);
	if (uuid.len != VCON_UUID_STRLEN)
		return init_mi_error(400, MI_SSTR("Bad uuid"));
	memcpy(u, uuid.s, VCON_UUID_STRLEN);
	u[VCON_UUID_STRLEN] = '\0';
	st[0] = '\0';
	if (start.len > 0 && start.len < (int)sizeof st) {
		memcpy(st, start.s, (size_t)start.len);
		st[start.len] = '\0';
	}
	if (vcon_media_report(u, file.s, (size_t)file.len, vcon_parse_epoch(st),
			tag.s, tag.s ? (size_t)tag.len : 0) != VCON_REPORT_ACCEPTED)
		return init_mi_error(400, MI_SSTR("Not accepted: unknown call, written call, or bad file name"));
	return init_mi_result_ok();
}
