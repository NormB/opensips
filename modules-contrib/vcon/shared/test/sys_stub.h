/*
 * vcon shared-layer tests: stand-ins for the proxy headers vcon_sys.h
 * brings in (str, LM_*, pkg/shm memory, gen_lock_t).  Single process, so
 * the lock is a flag that catches unbalanced use.
 */
#ifndef VCON_TEST_SYS_STUB_H
#define VCON_TEST_SYS_STUB_H
#include <stdio.h>
#include <stdlib.h>

typedef struct { char *s; int len; } str;
typedef int gen_lock_t;

extern int t_locked, t_lock_errors;
#define lock_init(l)    (*(l) = 0, 1)
#define lock_get(l)     do { if (t_locked) t_lock_errors++; t_locked = 1; } while (0)
#define lock_release(l) do { if (!t_locked) t_lock_errors++; t_locked = 0; } while (0)

#define shm_malloc malloc
#define shm_free free
#define pkg_malloc malloc
#define pkg_free free

extern char t_log[8192];
void t_logf(const char *lvl, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#define LM_ERR(...)    t_logf("ERR", __VA_ARGS__)
#define LM_WARN(...)   t_logf("WARN", __VA_ARGS__)
#define LM_NOTICE(...) t_logf("NOTICE", __VA_ARGS__)
#define LM_INFO(...)   t_logf("INFO", __VA_ARGS__)
#define LM_DBG(...)    do { } while (0)

#endif
