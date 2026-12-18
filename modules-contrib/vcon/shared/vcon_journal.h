/*
 * vcon module: the pending journal.  See vcon_journal.c.
 */
#ifndef VCON_JOURNAL_H
#define VCON_JOURNAL_H

#include <stddef.h>
#include "vcon_glue.h"
#include "vcon_state.h"

/* Serialize a context (lock held) into a pkg buffer; NULL on failure. */
char *vcon_journal_snapshot(struct vcon_ctx *ctx, size_t *len);

/* Atomically write <spool>/.pending/<uuid>.journal (no lock needed). */
int vcon_journal_write(const str *spool, const char *uuid, const char *buf, size_t len);

void vcon_journal_remove(const str *spool, const char *uuid);

/* mod_init: reload every valid journal; returns the count or -1. */
int vcon_journal_restore(const str *spool, int media_wait);

#endif
