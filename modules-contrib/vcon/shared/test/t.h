/* vcon shared-layer tests: common helpers. */
#ifndef VCON_TEST_T_H
#define VCON_TEST_T_H
#include "check.h"
#include "vcon_state.h"

/* what the proxy hooks saw (glue.c) */
extern long t_stats[VCON_ST_COUNT];
extern int t_ready_count;
extern char t_ready_status[32], t_ready_path[1024];
extern int t_ready_journal_present;   /* the journal still existed when the event ran */
extern int t_ticks;

/* A fresh call table and spool under out/<name>; returns the spool path. */
const char *t_setup(const char *name);
void t_teardown(void);
/* A started call: ACTIVE, with INVITE strings and invite_ms set. */
struct vcon_ctx *t_call(unsigned int flags);
/* Write a valid 8 kHz mono WAV of ms milliseconds into the media dir. */
void t_wav(const char *name, int ms);
int t_exists(const char *fmt, const char *uuid);
#endif
