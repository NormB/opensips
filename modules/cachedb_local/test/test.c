/*
 * Copyright (C) 2026 OpenSIPS Solutions
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include <tap.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#include "../../../mem/shm_mem.h"
#include "../cachedb_local.h"
#include "../hash.h"

#define KEYS 10000
#define PROCS 2

static struct shared {
	int at[PROCS];            /* the key each process is ready for */
	int got[PROCS][KEYS];     /* what its add returned */
} *sh;

static cachedb_con *con;

/* Each process does the same operation on key after key, at one moment. */
static void race(int (*op)(cachedb_con *, str *, int, int, int *))
{
	char name[16];
	str key = {name, 0};
	pid_t pid[PROCS];
	int p, q, k;

	memset(sh, 0, sizeof *sh);
	for (p = 0; p < PROCS; p++) {
		pid[p] = fork();
		if (pid[p])
			continue;
		for (k = 0; k < KEYS; k++) {
			key.len = sprintf(name, "k%d", k);
			__atomic_store_n(&sh->at[p], k + 1, __ATOMIC_SEQ_CST);
			for (q = 0; q < PROCS; q++)
				while (__atomic_load_n(&sh->at[q], __ATOMIC_SEQ_CST) < k + 1)
					;
			if (op(con, &key, 1, 0, &sh->got[p][k]) < 0)
				_exit(1);
		}
		_exit(0);
	}
	for (p = 0; p < PROCS; p++)
		waitpid(pid[p], NULL, 0);
}

/* on how many keys one process got FIRST and the other one SECOND */
static int one_each(int first, int second)
{
	int k, n = 0;

	for (k = 0; k < KEYS; k++)
		n += (sh->got[0][k] == first && sh->got[1][k] == second) ||
			(sh->got[0][k] == second && sh->got[1][k] == first);
	return n;
}

void mod_tests(void)
{
	static lcache_col_t col = {.size = 512};
	static lcache_con lcon = {.col = &col};
	static cachedb_con ccon = {.data = &lcon};

	col.malloc = shm_malloc_func;
	col.realloc = shm_realloc_func;
	col.free = shm_free_func;
	con = &ccon;
	sh = shm_malloc(sizeof *sh);
	if (!ok(sh && lcache_htable_init(&col) == 0, "a table"))
		return;

	race(lcache_htable_add);
	cmp_ok(one_each(1, 2), "==", KEYS, "of two adds to a new key one is the first");
	race(lcache_htable_add);
	cmp_ok(one_each(3, 4), "==", KEYS, "no add to an existing key is lost");
	race(lcache_htable_sub);
	cmp_ok(one_each(3, 2), "==", KEYS, "nor is a sub");

	lcache_htable_destroy(col.col_htable, col.free);
	shm_free(sh);
}
