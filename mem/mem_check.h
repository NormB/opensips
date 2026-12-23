/*
 * mem_check.h: checks of a debug build (-DMEM_CHECK), never of a release.
 *
 * Reports go to standard error, each line with the prefix MEMCHECK or
 * LOCKCHECK, and the process goes on, so that one run finds more than one
 * fault.
 *
 *   - freed memory is filled with 0xdb and held back, the oldest leaving
 *     first; a write into it is reported when it leaves
 *   - new memory is filled with 0xa5
 *   - a second free of the same memory names all three places
 *   - with -DMEM_CHECK_ASAN the shared pool's shadow memory is shared by all
 *     processes: AddressSanitizer reports each use after free and each
 *     overflow of it, whichever process freed it
 */
#ifndef mem_check_h
#define mem_check_h

#ifdef MEM_CHECK

struct qm_block;
struct qm_frag;

#define MC_FREED 0xdb
#define MC_NEW   0xa5

#ifdef MEM_CHECK_ASAN
void __asan_poison_memory_region(void const volatile *addr, unsigned long size);
void __asan_unpoison_memory_region(void const volatile *addr, unsigned long size);
#define MC_NO_ASAN __attribute__((no_sanitize_address))
void *mc_shm_map(unsigned long size);
#else
#define MC_NO_ASAN
#endif

/* what is written, with the stack of the caller; at most 40 a process
 * of memory and 400 of locks */
void mc_report(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* MEM_CHECK */
#endif
