/*
 * vcon module: build IETF vCons (draft-ietf-vcon-vcon-core-05) for the calls
 * the script selects.  README.md is the specification.
 *
 * This file is the OpenSIPS glue: parameters, vcon_start(), the dialog
 * callbacks, $vcon(...), MI and statistics.  The vCon itself is produced by
 * the proxy-independent core in core/, shared with the Kamailio module.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../sr_module.h"
#include "../../dprint.h"
#include "../../mem/mem.h"
#include "../../mem/shm_mem.h"
#include "../../mi/mi.h"
#include "../../pvar.h"
#include "../../statistics.h"
#include "../../parser/msg_parser.h"
#include "../../parser/parse_from.h"
#include "../../parser/parse_to.h"
#include "../../parser/parse_pai.h"
#include "../../modules/dialog/dlg_load.h"
#include "../../evi/evi_modules.h"
#include "../../evi/evi_params.h"
#include "../../status_report.h"
#include "../../ipc.h"
#include "core/vcon_uuid.h"
#include "shared/vcon_glue.h"
#include "shared/vcon_state.h"
#include "shared/vcon_writer.h"
#include "shared/vcon_journal.h"
#include "vcon_notify.h"

/* ---- parameters (README section 9) ---------------------------------- */

static char *spool_dir_p, *media_dir_p, *media_url_base_p, *uuid_domain_p,
	*server_id_p, *rtpengine_output_p = "mixed", *notify_token_p,
	*notify_root_p = "vcon";
str vcon_spool_dir, vcon_media_dir, vcon_media_url_base, vcon_server_id;
static str vcon_uuid_domain;
int vcon_inline_max_bytes = 5000000;
static int vcon_media_wait = 120;
int vcon_single_settle = 5;
int vcon_complete_retries = 5;
static int vcon_max_calls = 10000;
static int vcon_single_default;

/* ---- statistics (README section 10) --------------------------------- */

static stat_var *st[VCON_ST_COUNT];

void vcon_stat_add(enum vcon_stat s, long n)
{
	if (s >= 0 && s < VCON_ST_COUNT && st[s])
		update_stat(st[s], n);
}

int vcon_shutting_down(void)
{
	return sr_get_core_status() == STATE_TERMINATING;
}

/* the writer is an IPC-capable process: run what other processes sent it */
void vcon_writer_tick(void)
{
	ipc_handle_all_pending_jobs(IPC_FD_READ_SELF);
}

static unsigned long stat_active(void *unused)
{
	(void)unused;
	return (unsigned long)vcon_ctx_count(VCON_ACTIVE);
}

static unsigned long stat_waiting(void *unused)
{
	(void)unused;
	return (unsigned long)vcon_ctx_count(VCON_WAITING);
}

static struct dlg_binds dlgb;
static int dlg_ctx_idx = -1;

static int mod_init(void);
static void mod_destroy(void);
static int w_vcon_start(struct sip_msg *msg, str *flags);
static int pv_parse_vcon(pv_spec_p sp, const str *in);
static int pv_get_vcon(struct sip_msg *msg, pv_param_t *param, pv_value_t *res);
static mi_response_t *mi_vcon_list(const mi_params_t *params, struct mi_handler *h);

static const cmd_export_t cmds[] = {
	{"vcon_start", (cmd_function)w_vcon_start, {
		{CMD_PARAM_STR | CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE},
	{0, 0, {{0, 0, 0}}, 0}
};

static const param_export_t params[] = {
	{"spool_dir",        STR_PARAM, &spool_dir_p},
	{"media_dir",        STR_PARAM, &media_dir_p},
	{"media_url_base",   STR_PARAM, &media_url_base_p},
	{"inline_max_bytes", INT_PARAM, &vcon_inline_max_bytes},
	{"media_wait",       INT_PARAM, &vcon_media_wait},
	{"single_settle",    INT_PARAM, &vcon_single_settle},
	{"complete_retries", INT_PARAM, &vcon_complete_retries},
	{"rtpengine_output", STR_PARAM, &rtpengine_output_p},
	{"max_calls",        INT_PARAM, &vcon_max_calls},
	{"uuid_domain",      STR_PARAM, &uuid_domain_p},
	{"server_id",        STR_PARAM, &server_id_p},
	{"notify_token",     STR_PARAM, &notify_token_p},
	{"notify_root",      STR_PARAM, &notify_root_p},
	{0, 0, 0}
};

static const stat_export_t mod_stats[] = {
	{"started",          0, &st[VCON_ST_STARTED]},
	{"written",          0, &st[VCON_ST_WRITTEN]},
	{"media_ok",         0, &st[VCON_ST_MEDIA_OK]},
	{"media_missing",    0, &st[VCON_ST_MEDIA_MISSING]},
	{"notify_accepted",  0, &st[VCON_ST_NOTIFY_ACCEPTED]},
	{"notify_ignored",   0, &st[VCON_ST_NOTIFY_IGNORED]},
	{"notify_rejected",  0, &st[VCON_ST_NOTIFY_REJECTED]},
	{"fields_dropped",   0, &st[VCON_ST_FIELDS_DROPPED]},
	{"table_full",       0, &st[VCON_ST_TABLE_FULL]},
	{"active",           STAT_IS_FUNC, (stat_var **)stat_active},
	{"waiting",          STAT_IS_FUNC, (stat_var **)stat_waiting},
	{0, 0, 0}
};

static const mi_export_t mi_cmds[] = {
	{"vcon_list", "list the calls the vcon module is tracking", 0, 0, {
		{mi_vcon_list, {0}},
		{EMPTY_MI_RECIPE}}, {0}},
	{"vcon_media", "report a finished media file for a call", 0, 0, {
		{mi_vcon_media, {"uuid", "file", 0}},
		{mi_vcon_media, {"uuid", "file", "start_time", 0}},
		{mi_vcon_media, {"uuid", "file", "tag", 0}},
		{mi_vcon_media, {"uuid", "file", "start_time", "tag", 0}},
		{EMPTY_MI_RECIPE}}, {0}},
	{EMPTY_MI_EXPORT}
};

static const pv_export_t mod_pvs[] = {
	{ str_const_init("vcon"), 2000, pv_get_vcon, 0, pv_parse_vcon, 0, 0, 0 },
	{ {0, 0}, 0, 0, 0, 0, 0, 0, 0 }
};

static const proc_export_t procs[] = {
	{"vcon writer", 0, 0, vcon_writer_proc, 1, PROC_FLAG_INITCHILD | PROC_FLAG_HAS_IPC},
	{0, 0, 0, 0, 0, 0}
};

static const dep_export_t deps = {
	{
		{ MOD_TYPE_DEFAULT, "dialog", DEP_ABORT },
		{ MOD_TYPE_NULL, NULL, 0 },
	},
	{
		{ NULL, NULL },
	},
};

struct module_exports exports = {
	"vcon",
	MOD_TYPE_DEFAULT,
	MODULE_VERSION,
	DEFAULT_DLFLAGS,
	NULL,          /* load function */
	&deps,
	cmds,
	NULL,          /* async commands */
	params,
	mod_stats,
	mi_cmds,
	mod_pvs,
	NULL,          /* transformations */
	procs,
	NULL,          /* pre-init */
	mod_init,
	NULL,          /* response function */
	mod_destroy,
	NULL,          /* child init */
	NULL           /* reload confirm */
};

/* ---- E_VCON_READY (README section 8) --------------------------------- */

#define VCON_EVENT_READY "E_VCON_READY"

static event_id_t ev_ready = EVI_ERROR;
static evi_params_p ev_params;
static evi_param_p evp_uuid, evp_path, evp_callid, evp_status;

static int events_init(void)
{
	static str name = str_init(VCON_EVENT_READY);
	static str p_uuid = str_init("uuid"), p_path = str_init("path"),
		p_callid = str_init("call_id"), p_status = str_init("media_status");

	ev_ready = evi_publish_event(name);
	if (ev_ready == EVI_ERROR) {
		LM_ERR("cannot publish %s\n", VCON_EVENT_READY);
		return -1;
	}
	ev_params = pkg_malloc(sizeof *ev_params);
	if (!ev_params)
		return -1;
	memset(ev_params, 0, sizeof *ev_params);
	if (!(evp_uuid = evi_param_create(ev_params, &p_uuid))
			|| !(evp_path = evi_param_create(ev_params, &p_path))
			|| !(evp_callid = evi_param_create(ev_params, &p_callid))
			|| !(evp_status = evi_param_create(ev_params, &p_status))) {
		LM_ERR("cannot create the %s parameters\n", VCON_EVENT_READY);
		return -1;
	}
	return 0;
}

void vcon_raise_ready(const char *uuid, const char *path, const str *call_id,
		const char *status)
{
	str s;

	if (!evi_probe_event(ev_ready))
		return;
	s.s = (char *)uuid; s.len = (int)strlen(uuid);
	if (evi_param_set_str(evp_uuid, &s) < 0)
		return;
	s.s = (char *)path; s.len = (int)strlen(path);
	if (evi_param_set_str(evp_path, &s) < 0)
		return;
	if (evi_param_set_str(evp_callid, call_id) < 0)
		return;
	s.s = (char *)status; s.len = (int)strlen(status);
	if (evi_param_set_str(evp_status, &s) < 0)
		return;
	if (evi_raise_event(ev_ready, ev_params) < 0)
		LM_ERR("cannot raise %s\n", VCON_EVENT_READY);
}

/* ---- init ----------------------------------------------------------- */

static void set_str(str *dst, char *p)
{
	dst->s = p;
	dst->len = p ? (int)strlen(p) : 0;
}

static int make_dir(const char *path)
{
	if (mkdir(path, 0750) < 0 && errno != EEXIST) {
		LM_ERR("cannot create %s: %s\n", path, strerror(errno));
		return -1;
	}
	return 0;
}

static int mod_init(void)
{
	static char host[256];
	char tmp[1024];

	const char *err;

	set_str(&vcon_spool_dir, spool_dir_p);
	set_str(&vcon_media_dir, media_dir_p);
	set_str(&vcon_media_url_base, media_url_base_p);
	/* README 9; media_url_base: core-05 2.4.1, HTTPS MUST be used */
	if ((err = vcon_config_error())) {
		LM_ERR("%s\n", err);
		return -1;
	}
	if (!strcmp(rtpengine_output_p, "mixed"))
		vcon_single_default = 0;
	else if (!strcmp(rtpengine_output_p, "single"))
		vcon_single_default = 1;
	else {
		LM_ERR("rtpengine_output must be mixed or single (got \"%s\")\n", rtpengine_output_p);
		return -1;
	}
	if (vcon_max_calls <= 0 || vcon_media_wait <= 0 || vcon_inline_max_bytes < 0
			|| vcon_single_settle < 0 || vcon_complete_retries < 0) {
		LM_ERR("max_calls and media_wait must be positive, the other limits not negative\n");
		return -1;
	}
	if (!uuid_domain_p || !*uuid_domain_p) {
		if (gethostname(host, sizeof host - 1) < 0 || !host[0]) {
			LM_ERR("uuid_domain is not set and the host name is unknown\n");
			return -1;
		}
		uuid_domain_p = host;
	}
	set_str(&vcon_uuid_domain, uuid_domain_p);
	set_str(&vcon_server_id, server_id_p && *server_id_p ? server_id_p : uuid_domain_p);

	if (make_dir(spool_dir_p) < 0)
		return -1;
	snprintf(tmp, sizeof tmp, "%s/.tmp", spool_dir_p);
	if (make_dir(tmp) < 0)
		return -1;
	snprintf(tmp, sizeof tmp, "%s/.pending", spool_dir_p);
	if (make_dir(tmp) < 0)
		return -1;

	if (load_dlg_api(&dlgb) != 0) {
		LM_ERR("cannot load the dialog API\n");
		return -1;
	}
	dlg_ctx_idx = dlgb.dlg_ctx_register_ptr(NULL);
	if (dlg_ctx_idx < 0) {
		LM_ERR("cannot register a dialog context slot\n");
		return -1;
	}
	if (vcon_state_init(vcon_max_calls, &vcon_uuid_domain) < 0)
		return -1;
	if (events_init() < 0)
		return -1;
	if (vcon_journal_restore(&vcon_spool_dir, vcon_media_wait) < 0)
		return -1;
	if (notify_token_p && *notify_token_p) {
		str tok, root;
		set_str(&tok, notify_token_p);
		set_str(&root, notify_root_p);
		if (vcon_notify_init(&tok, &root) < 0)
			return -1;
	}
	srandom((unsigned)getpid() ^ (unsigned)vcon_now_ms());
	return 0;
}

static void mod_destroy(void)
{
	/* the call table is not freed: the dialog module's own destroy can run
	 * after this one and fires DLGCB_DESTROY for every dialog left, which
	 * looks the calls up.  Shared memory goes with the process. */
}

/* ---- capture from the INVITE ------------------------------------------ */

/*
 * A display name without its surrounding quotes and quoted-pair escapes
 * (RFC 3261 25.1), written into out.  The writer escapes it again for JSON.
 */
static void unquote(const str *in, str *out, char *buf, int bufsz)
{
	int i, n = 0, len = in->len;
	const char *s = in->s;

	while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t'))
		len--;
	while (len > 0 && (*s == ' ' || *s == '\t')) {
		s++;
		len--;
	}
	if (len >= 2 && s[0] == '"' && s[len - 1] == '"') {
		for (i = 1; i < len - 1 && n < bufsz; i++) {
			if (s[i] == '\\' && i + 1 < len - 1)
				i++;
			buf[n++] = s[i];
		}
		out->s = buf;
		out->len = n;
	} else {
		out->s = (char *)s;
		out->len = len;
	}
}

static struct hdr_field *find_hdr(struct sip_msg *msg, const char *name, int len)
{
	struct hdr_field *h;

	for (h = msg->headers; h; h = h->next)
		if (h->name.len == len && !strncasecmp(h->name.s, name, (size_t)len))
			return h;
	return NULL;
}

static int parse_flags(const str *f, unsigned int *flags)
{
	const char *p, *end;

	*flags = vcon_single_default ? VCON_F_SINGLE : 0;
	if (!f || !f->s || !f->len)
		return 0;
	p = f->s;
	end = f->s + f->len;
	while (p < end) {
		const char *c = memchr(p, ',', (size_t)(end - p));
		int n = (int)((c ? c : end) - p);

		while (n > 0 && (*p == ' ' || *p == '\t')) { p++; n--; }
		while (n > 0 && (p[n - 1] == ' ' || p[n - 1] == '\t')) n--;
		if (n == 8 && !strncmp(p, "no-media", 8))
			*flags |= VCON_F_NO_MEDIA;
		else if (n == 6 && !strncmp(p, "inline", 6))
			*flags |= VCON_F_INLINE;
		else if (n == 3 && !strncmp(p, "pai", 3))
			*flags |= VCON_F_PAI;
		else if (n == 11 && !strncmp(p, "media=mixed", 11))
			*flags &= ~VCON_F_SINGLE;
		else if (n == 12 && !strncmp(p, "media=single", 12))
			*flags |= VCON_F_SINGLE;
		else if (n) {
			LM_ERR("unknown vcon_start flag \"%.*s\"\n", n, p);
			return -1;
		}
		p = c ? c + 1 : end;
	}
	return 0;
}

/* ---- dialog callbacks ---------------------------------------------- */

/*
 * The dialog holds only the call's UUID (an shm copy, freed with the
 * dialog): the writer frees the context once the vCon is written, which
 * can be before the dialog is gone, so every use looks the context up.
 */
static void free_key(void *key)
{
	shm_free(key);
}

static void dlg_cb(struct dlg_cell *dlg, int type, struct dlg_cb_params *params)
{
	const char *key = (const char *)*params->param;
	unsigned long long now = vcon_now_ms();
	struct vcon_ctx *ctx;
	struct sip_msg *rpl;

	if (!key)
		return;
	vcon_lock();
	ctx = vcon_ctx_find(key);
	if (!ctx) {
		vcon_unlock();
		return;
	}
	switch (type) {
	case DLGCB_CONFIRMED:
		vcon_call_answered(ctx, now, &dlg->legs[callee_idx(dlg)].tag);
		break;
	case DLGCB_FAILED:
		rpl = params->msg;
		vcon_call_failed(ctx, now, rpl && rpl != FAKED_REPLY
			&& rpl->first_line.type == SIP_REPLY
			? (int)rpl->first_line.u.reply.statuscode : 408);
		break;
	case DLGCB_TERMINATED:
	case DLGCB_EXPIRED:
		vcon_call_ended(ctx, now, vcon_media_wait);
		break;
	case DLGCB_DESTROY:
		/* the last word: a call still active ends here */
		vcon_call_gone(ctx, now, vcon_media_wait);
		break;
	}
	vcon_unlock();
}

/* ---- vcon_start() --------------------------------------------------- */

static int w_vcon_start(struct sip_msg *msg, str *flags_s)
{
	static char caller_nbuf[256], callee_nbuf[256];
	struct dlg_cell *dlg;
	struct vcon_ctx *ctx;
	char *key;
	struct to_body *from, *to, *pai = NULL;
	struct hdr_field *sid;
	unsigned int flags;
	str caller_name = {0, 0}, callee_name = {0, 0}, empty = {0, 0};
	const str *v[7];

	if (msg->first_line.type != SIP_REQUEST || msg->REQ_METHOD != METHOD_INVITE
			|| get_to(msg) == NULL) {
		LM_ERR("vcon_start() works on an initial INVITE only\n");
		return -1;
	}
	if (parse_headers(msg, HDR_EOH_F, 0) < 0 || parse_from_header(msg) < 0
			|| !msg->to || !msg->callid) {
		LM_ERR("cannot parse the INVITE\n");
		return -1;
	}
	to = get_to(msg);
	if (to->tag_value.len) {
		LM_ERR("vcon_start() works on an initial INVITE only (To has a tag)\n");
		return -1;
	}
	if (parse_flags(flags_s, &flags) < 0)
		return -1;

	dlg = dlgb.get_dlg();
	if (!dlg) {
		if (dlgb.create_dlg(msg, 0) < 0) {
			LM_ERR("cannot create the dialog\n");
			return -1;
		}
		dlg = dlgb.get_dlg();
		if (!dlg)
			return -1;
	}
	if (dlgb.dlg_ctx_get_ptr(dlg, dlg_ctx_idx))
		return -2;

	ctx = vcon_ctx_new();
	if (!ctx) {
		vcon_stat_add(VCON_ST_TABLE_FULL, 1);
		LM_WARN("max_calls (%d) reached, no vCon for this call\n", vcon_max_calls);
		return -3;
	}
	ctx->flags = flags;
	ctx->invite_ms = vcon_now_ms();

	from = get_from(msg);
	if ((flags & VCON_F_PAI) && parse_pai_header(msg) == 0 && msg->pai)
		pai = get_pai(msg);
	if (pai)
		unquote(&pai->display, &caller_name, caller_nbuf, sizeof caller_nbuf);
	else
		unquote(&from->display, &caller_name, caller_nbuf, sizeof caller_nbuf);
	unquote(&to->display, &callee_name, callee_nbuf, sizeof callee_nbuf);
	sid = find_hdr(msg, "Session-ID", 10);

	v[0] = pai ? &pai->uri : &from->uri;
	v[1] = &caller_name;
	v[2] = &to->uri;
	v[3] = &callee_name;
	v[4] = sid ? &sid->body : &empty;
	v[5] = &msg->callid->body;
	v[6] = &from->tag_value;
	key = shm_malloc(VCON_UUID_LEN + 1);
	if (key)
		memcpy(key, ctx->uuid, VCON_UUID_LEN + 1);
	if (!key || vcon_ctx_set_strings(ctx, v) < 0
			|| dlgb.register_dlgcb(dlg, DLGCB_CONFIRMED | DLGCB_FAILED | DLGCB_TERMINATED
				| DLGCB_EXPIRED | DLGCB_DESTROY, dlg_cb, key, free_key) != 0) {
		LM_ERR("cannot track the call\n");
		if (key)
			shm_free(key);
		vcon_lock();
		vcon_ctx_free(ctx);
		vcon_unlock();
		return -1;
	}
	/* the callback owns key; the context slot only borrows it */
	dlgb.dlg_ctx_put_ptr(dlg, dlg_ctx_idx, key);
	vcon_stat_add(VCON_ST_STARTED, 1);
	return 1;
}

/* ---- $vcon(name) ---------------------------------------------------- */

enum { PV_UUID = 1, PV_RTPENGINE, PV_STATE };

static int pv_parse_vcon(pv_spec_p sp, const str *in)
{
	int id = 0;

	if (!in || !in->s)
		return -1;
	if (in->len == 4 && !strncmp(in->s, "uuid", 4))
		id = PV_UUID;
	else if (in->len == 9 && !strncmp(in->s, "rtpengine", 9))
		id = PV_RTPENGINE;
	else if (in->len == 5 && !strncmp(in->s, "state", 5))
		id = PV_STATE;
	else {
		LM_ERR("unknown $vcon(%.*s)\n", in->len, in->s);
		return -1;
	}
	sp->pvp.pvn.type = PV_NAME_INTSTR;
	sp->pvp.pvn.u.isname.type = 0;
	sp->pvp.pvn.u.isname.name.n = id;
	return 0;
}

static int pv_get_vcon(struct sip_msg *msg, pv_param_t *param, pv_value_t *res)
{
	static char out[160];
	static const char *states[] = { "active", "waiting_media", "ready", "writing" };
	struct dlg_cell *dlg = dlgb.get_dlg();
	struct vcon_ctx *ctx;
	const char *key;
	str s;

	if (!dlg || !(key = dlgb.dlg_ctx_get_ptr(dlg, dlg_ctx_idx)))
		return pv_get_null(msg, param, res);
	s.s = out;
	switch (param->pvn.u.isname.name.n) {
	case PV_UUID:
		s.len = snprintf(out, sizeof out, "%s", key);
		break;
	case PV_RTPENGINE:
		/* README 4.2: record under the module's name and key */
		s.len = snprintf(out, sizeof out,
			"record-call=yes metadata=vcon:%s recording-pattern=%s-%%t", key, key);
		break;
	case PV_STATE:
		/* the writer releases the call once its vCon is done with */
		vcon_lock();
		ctx = vcon_ctx_find(key);
		s.len = snprintf(out, sizeof out, "%s", ctx ? states[ctx->state] : "done");
		vcon_unlock();
		break;
	default:
		return pv_get_null(msg, param, res);
	}
	return pv_get_strval(msg, param, res, &s);
}

/* ---- MI ------------------------------------------------------------- */

struct mi_list_arg {
	mi_item_t *arr;
	int err;
};

static int mi_list_one(struct vcon_ctx *ctx, void *arg)
{
	static const char *states[] = { "active", "waiting_media", "ready", "writing" };
	struct mi_list_arg *a = arg;
	mi_item_t *o = add_mi_object(a->arr, 0, 0);

	if (!o || add_mi_string(o, MI_SSTR("uuid"), ctx->uuid, VCON_UUID_LEN) < 0
			|| add_mi_string(o, MI_SSTR("call_id"), ctx->call_id.s, ctx->call_id.len) < 0
			|| add_mi_string(o, MI_SSTR("state"), states[ctx->state],
				(int)strlen(states[ctx->state])) < 0
			|| add_mi_string(o, MI_SSTR("from_tag"), ctx->from_tag.s, ctx->from_tag.len) < 0
			|| add_mi_number(o, MI_SSTR("files"), ctx->nfiles) < 0) {
		a->err = 1;
		return 1;
	}
	return 0;
}

static mi_response_t *mi_vcon_list(const mi_params_t *params, struct mi_handler *h)
{
	mi_response_t *resp;
	mi_item_t *arr;
	struct mi_list_arg a;

	(void)params; (void)h;
	resp = init_mi_result_array(&arr);
	if (!resp)
		return 0;
	a.arr = arr;
	a.err = 0;
	vcon_lock();
	vcon_ctx_foreach(mi_list_one, &a);
	vcon_unlock();
	if (a.err) {
		free_mi_response(resp);
		return init_mi_error(500, MI_SSTR("Internal error"));
	}
	return resp;
}
