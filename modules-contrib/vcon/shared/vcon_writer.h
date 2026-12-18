/*
 * vcon module: the writer process.  See vcon_writer.c.
 */
#ifndef VCON_WRITER_H
#define VCON_WRITER_H

/* Main loop of the "vcon writer" process; never returns. */
/* The writer process's main loop; never returns. */
void vcon_writer_proc(int rank);

/* One call: take the next one that is due and write it (or put it back for
 * a later attempt).  Returns 1 if it handled a call, 0 if none was due. */
int vcon_writer_step(void);

/* Journal every call that needs it and has changed (README section 11). */
void vcon_writer_journal(void);

/* NULL when the paths in the configuration are usable, else the reason
 * (mod_init refuses to start with it). */
const char *vcon_config_error(void);

#endif
