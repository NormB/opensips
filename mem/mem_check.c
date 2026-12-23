/*
 * mem_check.c: see mem_check.h. In a release build this file is empty.
 */
#ifdef MEM_CHECK
#include <execinfo.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "q_malloc.h"
#include "mem_check.h"

static int mc_reports, lc_reports;

static int mc_head(char *buf, int size, const char *what)
{
	struct timespec t;

	clock_gettime(CLOCK_REALTIME, &t);
	return snprintf(buf, size, "%s %ld.%03ld pid=%d ", what,
		(long)t.tv_sec, t.tv_nsec / 1000000, getpid());
}

static void mc_vreport(const char *what, const char *fmt, va_list ap)
{
	char buf[1024];
	void *stack[40];
	int n;

	n = mc_head(buf, sizeof(buf), what);
	n += vsnprintf(buf + n, sizeof(buf) - n - 1, fmt, ap);
	if (n > (int)sizeof(buf) - 2)
		n = sizeof(buf) - 2;
	buf[n++] = '\n';
	if (write(2, buf, n) < 0)
		return;
	n = backtrace(stack, 40);
	backtrace_symbols_fd(stack, n, 2);
}

void mc_report(const char *fmt, ...)
{
	va_list ap;

	if (++mc_reports > 40)
		return;
	va_start(ap, fmt);
	mc_vreport("MEMCHECK", fmt, ap);
	va_end(ap);
}

#ifdef DBG_LOCK
void lc_report(const char *fmt, ...)
{
	va_list ap;

	if (++lc_reports > 400)
		return;
	va_start(ap, fmt);
	mc_vreport("LOCKCHECK", fmt, ap);
	va_end(ap);
}

/* called on each turn of the wait for a lock; reports after 5 s and then
 * every 5 s. Returns the time of the next report. */
long lc_waits(long next, volatile void *lock, const char *file,
	const char *func, unsigned int line, const char *hfile, const char *hfunc,
	unsigned long hline, int holder)
{
	static long start;
	struct timespec t;
	long now;

	clock_gettime(CLOCK_MONOTONIC, &t);
	now = t.tv_sec * 1000 + t.tv_nsec / 1000000;
	if (!next) {
		start = now;
		return now + 5000;
	}
	if (now < next)
		return next;
	lc_report("has waited %ld s for lock %p at %s:%s:%u, taken by pid=%d"
		" at %s:%s:%lu", (now - start) / 1000, lock, file, func, line, holder,
		hfile ? hfile : "?", hfunc ? hfunc : "?", hline);
	return now + 5000;
}
#endif

#ifdef MEM_CHECK_ASAN
#define MC_ALIGN (1UL << 20)

void __asan_get_shadow_mapping(unsigned long *scale, unsigned long *offset);
void __asan_set_error_report_callback(void (*cb)(const char *));
void *__asan_get_report_address(void);

/* after a report: which piece of the shared pool the address is in */
MC_NO_ASAN static void mc_explain(const char *text)
{
	struct qm_block *qm = shm_block;
	char *addr = __asan_get_report_address(), buf[1024];
	struct qm_frag *f, *next;
	struct qm_frag_end *e;
	int n;

	(void)text;
	if (!qm || addr < (char *)qm->first_frag || addr >= (char *)qm->last_frag_end)
		return;
	for (f = qm->first_frag; (char *)f < (char *)qm->last_frag_end; f = next) {
		e = (struct qm_frag_end *)((char *)(f + 1) + f->size);
		next = (struct qm_frag *)(e + 1);
		if (addr >= (char *)next)
			continue;
		n = mc_head(buf, sizeof(buf), "MEMCHECK");
		n += snprintf(buf + n, sizeof(buf) - n, "shared address %p is %ld bytes"
			" into %lu bytes %p, %s; last %s:%s:%lu, before %s:%s:%lu, by pid=%lu\n",
			addr, (long)(addr - (char *)(f + 1)), f->size, f + 1,
			f->u.is_free ? "free" : (e->reserved1 & 1) ? "freed" : "in use",
			f->dbg[0].file ? f->dbg[0].file : "?", f->dbg[0].func ? f->dbg[0].func : "?", f->dbg[0].line,
			f->dbg[1].file ? f->dbg[1].file : "?", f->dbg[1].func ? f->dbg[1].func : "?", f->dbg[1].line,
			e->reserved2);
		if (n > (int)sizeof(buf))
			n = sizeof(buf);
		if (write(2, buf, n) < 0)
			return;
		return;
	}
}

/* the shared pool, with its shadow memory shared as well: must be called
 * before the first fork */
void *mc_shm_map(unsigned long size)
{
	unsigned long scale, offset, a;
	char *p;

	size = (size + MC_ALIGN - 1) & ~(MC_ALIGN - 1);
	p = mmap(NULL, size + MC_ALIGN, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (p == MAP_FAILED)
		return MAP_FAILED;
	a = ((unsigned long)p + MC_ALIGN - 1) & ~(MC_ALIGN - 1);
	p = mmap((void *)a, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	if (p == MAP_FAILED)
		return MAP_FAILED;
	__asan_get_shadow_mapping(&scale, &offset);
	if (mmap((void *)((a >> scale) + offset), size >> scale, PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0) == MAP_FAILED)
		return MAP_FAILED;
	__asan_set_error_report_callback(mc_explain);
	return p;
}
#endif /* MEM_CHECK_ASAN */
#endif /* MEM_CHECK */
