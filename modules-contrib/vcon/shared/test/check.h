/* Minimal test harness for the vcon core: no dependencies. */
#ifndef VCON_TEST_CHECK_H
#define VCON_TEST_CHECK_H
#include <stdio.h>
#include <string.h>

extern int t_run, t_fail;

#define CHECK(cond) do { t_run++; if (!(cond)) { t_fail++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

#define CHECK_STR(got, want) do { const char *g_ = (got), *w_ = (want); t_run++; \
	if (!g_ || strcmp(g_, w_) != 0) { t_fail++; \
	fprintf(stderr, "FAIL %s:%d: got \"%s\" want \"%s\"\n", __FILE__, __LINE__, \
		g_ ? g_ : "(null)", w_); } } while (0)

#define CHECK_MEM(got, glen, want, wlen) do { t_run++; \
	if ((size_t)(glen) != (size_t)(wlen) || memcmp((got), (want), (wlen)) != 0) { t_fail++; \
	fprintf(stderr, "FAIL %s:%d: %.*s (len %zu) != %.*s (len %zu)\n", __FILE__, __LINE__, \
		(int)(glen), (const char *)(got), (size_t)(glen), (int)(wlen), (const char *)(want), (size_t)(wlen)); } } while (0)

#endif
