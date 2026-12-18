/*
 * vcon module: the interface between the shared layer (this directory) and
 * the proxy that hosts it (README section 13).
 *
 * Everything in shared/ is identical in the OpenSIPS and Kamailio trees and
 * pinned by shared/MANIFEST.  It reaches the proxy only through:
 *
 *  - vcon_sys.h, one directory up: the proxy's headers for str, logging
 *    (LM_*), pkg and shm memory, and gen_lock_t;
 *  - the configuration below, defined by the proxy's module file;
 *  - the four hooks below, implemented by the proxy's module file.
 */
#ifndef VCON_GLUE_H
#define VCON_GLUE_H

#ifdef VCON_SYS_H_FILE
#include VCON_SYS_H_FILE         /* the shared-layer tests (test/sys_stub.h) */
#else
#include "../vcon_sys.h"
#endif

/* configuration (README section 9) */
extern str vcon_spool_dir, vcon_media_dir, vcon_media_url_base, vcon_server_id;
extern int vcon_inline_max_bytes, vcon_complete_retries, vcon_single_settle;

/* statistics (README section 10) */
enum vcon_stat {
	VCON_ST_STARTED = 0,
	VCON_ST_WRITTEN,
	VCON_ST_MEDIA_OK,
	VCON_ST_MEDIA_MISSING,
	VCON_ST_NOTIFY_ACCEPTED,
	VCON_ST_NOTIFY_IGNORED,
	VCON_ST_NOTIFY_REJECTED,
	VCON_ST_FIELDS_DROPPED,
	VCON_ST_TABLE_FULL,
	VCON_ST_COUNT
};

/* Add n to a statistic. */
void vcon_stat_add(enum vcon_stat st, long n);

/* A vCon is on disk: raise the proxy's ready event (README section 8). */
void vcon_raise_ready(const char *uuid, const char *path, const str *call_id,
		const char *media_status);

/* Non-zero once the proxy is stopping: the writer then stops at once. */
int vcon_shutting_down(void);

/* Called by the writer process once per pass (every 100 ms): the proxy's
 * per-process upkeep (configuration updates, pending IPC jobs). */
void vcon_writer_tick(void);

#endif
