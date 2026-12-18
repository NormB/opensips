/*
 * vcon module: per-call state in shared memory (README section 11).
 *
 * Every process that touches a call (the SIP worker of the INVITE or BYE, the
 * dialog timer, the MI process, httpd, the writer) goes through this table,
 * under one lock.  A context is created by vcon_start(), changed by dialog
 * callbacks and media notices, and freed by the writer once its vCon is on
 * disk.
 */
#ifndef VCON_STATE_H
#define VCON_STATE_H

#include "vcon_glue.h"
#include "../core/vcon_uuid.h"
#include "../core/vcon_hash.h"

#define VCON_MAX_FILES 8

enum vcon_state {
	VCON_ACTIVE = 0,      /* dialog in progress */
	VCON_WAITING,         /* ended, answered, waiting for media */
	VCON_READY,           /* everything known: the writer may build it */
	VCON_WRITING,         /* the writer owns it */
};

#define VCON_F_NO_MEDIA  (1 << 0)
#define VCON_F_INLINE    (1 << 1)
#define VCON_F_SINGLE    (1 << 2)   /* per-stream output, else mixed */
#define VCON_F_PAI       (1 << 3)
#define VCON_F_OVERFLOW  (1 << 4)   /* more files reported than a vCon keeps */

/* One media file reported for a call. */
struct vcon_file {
	char name[64];                     /* "<uuid>-<type>.<fmt>", already validated */
	char tag[64];                      /* X-Recording-Tag, may be empty */
	unsigned long long start_ms;       /* X-Recording-Stream-Start-Time, 0 if unknown */
	long long seen_size;               /* MP3: size at the last check, -1 before the first */
};

struct vcon_ctx {
	char uuid[VCON_UUID_LEN + 1];
	enum vcon_state state;
	unsigned int flags;
	unsigned long long invite_ms, answer_ms, end_ms;
	int final_code;
	unsigned long long deadline_ms;    /* WAITING: give up on media */
	unsigned long long last_notice_ms; /* single: settle timer */
	int retries;                       /* completeness re-checks so far */
	int io_failures;                   /* failed attempts to write the vCon */
	unsigned long long retry_at_ms;
	int nfiles;
	struct vcon_file files[VCON_MAX_FILES];
	unsigned int journal_gen;          /* nfiles + 1 when last journaled, 0 never */
	unsigned long long journal_retry_ms; /* after a failed journal write */
	/* strings captured from the INVITE (shm copies, in buf) */
	str caller_uri, caller_name, callee_uri, callee_name;
	str session_id, call_id, from_tag, to_tag;
	char *buf;
	char *tag_buf;                     /* to-tag, set at answer time */
};

int vcon_state_init(int max_calls, const str *uuid_domain);
void vcon_state_destroy(void);

void vcon_lock(void);
void vcon_unlock(void);

/* Allocate a context with a fresh UUID; NULL when the table is full.
 * Called without the lock held. */
struct vcon_ctx *vcon_ctx_new(void);
/* A context with a known UUID (journal restore); NULL if full or taken. */
struct vcon_ctx *vcon_ctx_restore(const char *uuid);
/* Find by UUID (lock held). */
struct vcon_ctx *vcon_ctx_find(const char *uuid);
/* Release a context (lock held). */
void vcon_ctx_free(struct vcon_ctx *ctx);
/* Iterate (lock held): calls f for every live context until it returns != 0. */
void vcon_ctx_foreach(int (*f)(struct vcon_ctx *ctx, void *arg), void *arg);
/* Counts by state, for the statistics (takes the lock). */
int vcon_ctx_count(enum vcon_state st);

/* Copy the INVITE strings (caller uri/name, callee uri/name, Session-ID,
 * Call-ID, from-tag) into one shm block owned by ctx. */
int vcon_ctx_set_strings(struct vcon_ctx *ctx, const str *v[7]);
/* Replace the to-tag once the dialog is confirmed (lock held). */
int vcon_ctx_set_to_tag(struct vcon_ctx *ctx, const str *tag);

/*
 * Dialog events (lock held).  Each acts only in the state it applies to, so
 * events arriving in any order (a 2xx after a failure, an expiry after a
 * BYE) never move a call backwards, and none touches a call the writer owns
 * (VCON_WRITING).
 */
/* The 2xx: answer time and to-tag.  Revives a call failed a moment ago. */
void vcon_call_answered(struct vcon_ctx *ctx, unsigned long long now, const str *to_tag);
/* A final negative reply before any answer: ready to write. */
void vcon_call_failed(struct vcon_ctx *ctx, unsigned long long now, int code);
/* BYE or expiry: wait up to media_wait seconds for the media of an
 * answered, recorded call; otherwise ready to write. */
void vcon_call_ended(struct vcon_ctx *ctx, unsigned long long now, int media_wait);
/* The dialog is being destroyed: a call still ACTIVE ends here (a dialog
 * with no transaction, an early dialog cleaned up), never left behind. */
void vcon_call_gone(struct vcon_ctx *ctx, unsigned long long now, int media_wait);

unsigned long long vcon_now_ms(void);

#endif
