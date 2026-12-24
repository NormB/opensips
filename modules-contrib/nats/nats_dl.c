/*
 * Copyright (C) 2026 OpenSIPS Solutions
 * Copyright (C) 2026 Norm Brandinger <n.brandinger@gmail.com>
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 */

/*
 * nats_dl.c -- runtime dlopen of libnats + dlsym population of the
 * function-pointer table declared in nats_dl.h.  See that header
 * for the architectural rationale.
 */

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#include "nats_dl.h"
#include "../../dprint.h"

/*
 * Global function-pointer table.  Defined here, declared extern in
 * nats_dl.h, populated by nats_dl_load().
 */
nats_dl_funcs_t nats_dl;

#include <execinfo.h>
#include <time.h>
static nats_dl_funcs_t _real;
static double tnow(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e3+t.tv_nsec/1e6; }
static void tslow(const char *op, const char *key, int st, double t0)
{
	double d = tnow() - t0; void *a[14]; char **n, b[900]; int i, c, l = 0;
	if (d < 100) return;
	c = backtrace(a, 14); n = backtrace_symbols(a, c); b[0] = 0;
	for (i = 2; n && i < c && l < 780; i++) {
		const char *q = strrchr(n[i], '/'); char *e = strchr(n[i], ')');
		if (e) e[1] = 0;
		l += snprintf(b + l, 100, " %.95s", q ? q + 1 : n[i]);
	}
	free(n);
	LM_NOTICE("NATSTIME %.0f ms %s %.60s st=%d <%s\n", d, op, key ? key : "", st, b);
}
#define W(sym, key, params, args) \
static natsStatus t_##sym params { double t0 = tnow(); natsStatus st = _real.sym args; tslow(#sym, key, st, t0); return st; }
W(kvStore_Get, key, (kvEntry **e, kvStore *kv, const char *key), (e, kv, key))
W(kvStore_Put, key, (uint64_t *r, kvStore *kv, const char *key, const void *d, int n), (r, kv, key, d, n))
W(kvStore_Delete, key, (kvStore *kv, const char *key), (kv, key))
W(kvStore_CreateString, key, (uint64_t *r, kvStore *kv, const char *key, const char *d), (r, kv, key, d))
W(kvStore_UpdateString, key, (uint64_t *r, kvStore *kv, const char *key, const char *d, uint64_t l), (r, kv, key, d, l))
W(kvStore_CreateWithTTL, key, (uint64_t *r, kvStore *kv, const char *key, const void *d, int n, int64_t ttl), (r, kv, key, d, n, ttl))
W(kvStore_KeysWithFilters, f ? f[0] : "", (kvKeysList *k, kvStore *kv, const char **f, int n, const kvWatchOptions *o), (k, kv, f, n, o))
W(kvStore_Keys, "", (kvKeysList *k, kvStore *kv, const kvWatchOptions *o), (k, kv, o))
W(js_KeyValue, b, (kvStore **kv, jsCtx *js, const char *b), (kv, js, b))
W(js_CreateKeyValue, c->Bucket, (kvStore **kv, jsCtx *js, kvConfig *c), (kv, js, c))
W(js_PublishMsg, "", (jsPubAck **a, jsCtx *js, natsMsg *m, jsPubOptions *o, jsErrCode *e), (a, js, m, o, e))
W(js_GetStreamInfo, n, (jsStreamInfo **i, jsCtx *js, const char *n, jsOptions *o, jsErrCode *e), (i, js, n, o, e))
W(js_DirectGetMsg, n, (natsMsg **m, jsCtx *js, const char *n, jsOptions *o, jsDirectGetMsgOptions *d), (m, js, n, o, d))

/*
 * dlopen handle and the path that was successfully loaded.  Both
 * are owned by this translation unit; nats_dl_path() returns a
 * borrowed pointer to _path.
 */
static void       *_handle = NULL;
static const char *_path   = NULL;

/*
 * try_dlopen -- dlopen with RTLD_NOW | RTLD_GLOBAL.
 *
 * RTLD_NOW: resolve every symbol up-front so a missing function
 *           surfaces here instead of at first call from production
 *           code paths.
 * RTLD_GLOBAL: place libnats's symbols in the global dynamic-linker
 *           namespace.  Currently unused (no other DT_NEEDED in this
 *           tree resolves against libnats), but cheap and forwards-
 *           compatible if a future module wants to mix dlopen +
 *           DT_NEEDED.
 */
static void *try_dlopen(const char *path)
{
	return dlopen(path, RTLD_NOW | RTLD_GLOBAL);
}

/*
 * Default SONAME tried when no explicit path or env override is set.
 * The dev-package symlink (libnats.so) is what every distro's
 * `libnats-dev` / `libnats-devel` ships, and what the build's
 * pkg-config probe found at compile time.  ld.so's standard search
 * (LD_LIBRARY_PATH, ldconfig cache, default /lib + /usr/lib) finds
 * whichever libnats install the operator has activated -- exactly
 * the same selection mechanism every other shared lib uses.
 *
 * Operators with multiple libnats installs (e.g. an openssl-linked
 * one and a wolfssl-linked one side-by-side) point at the desired
 * variant via $NATS_DL_LIBNATS_PATH.  Lib/nats deliberately does
 * NOT bake in install-prefix conventions like /opt/libnats-wolfssl/
 * -- those are deployment policy, not library policy.
 */
#define NATS_DL_DEFAULT_SONAME "libnats.so"

/* The libnats version of the headers this file was compiled against; a
 * unit test can put another one in its place to reach the refusal of a
 * library of another version without building one. */
#ifdef UNIT_TESTS
static uint32_t _test_compiled_version;
#define NATS_DL_COMPILED_VERSION \
	(_test_compiled_version ? _test_compiled_version : NATS_VERSION_NUMBER)

void nats_dl_test_compiled_version(uint32_t version)
{
	_test_compiled_version = version;
}
#else
#define NATS_DL_COMPILED_VERSION NATS_VERSION_NUMBER
#endif

int nats_dl_version_compatible(uint32_t compiled, uint32_t runtime)
{
	/* major.minor live in the upper bits; the low byte is the patch */
	return (compiled >> 8) == (runtime >> 8);
}

int nats_dl_check_version(void *handle, const char *path)
{
	uint32_t (*get_version)(void);
	uint32_t runtime;

	get_version = (uint32_t (*)(void)) dlsym(handle, "nats_GetVersionNumber");
	if (!get_version) {
		LM_ERR("nats_dl: '%s' does not export nats_GetVersionNumber; "
		       "not a usable libnats\n", path);
		return -1;
	}
	runtime = get_version();
	if (!nats_dl_version_compatible(NATS_DL_COMPILED_VERSION, runtime)) {
		LM_ERR("nats_dl: '%s' is libnats %u.%u.%u but opensips was "
		       "compiled against libnats %s headers; their struct "
		       "layouts differ (e.g. kvWatchOptions), so loading it "
		       "would corrupt memory.  Rebuild the NATS modules "
		       "against the libnats you load, or point "
		       "$NATS_DL_LIBNATS_PATH at a matching build.\n",
		       path, runtime >> 16, (runtime >> 8) & 0xff,
		       runtime & 0xff, NATS_VERSION_STRING);
		return -1;
	}
	return 0;
}

int nats_dl_load(const char *libnats_path)
{
	const char *env_override;

	if (_handle)
		return 0;  /* idempotent */

	/*
	 * Explicit path argument wins (caller knows exactly what they
	 * want).  No env var or default considered.
	 */
	if (libnats_path && *libnats_path) {
		_handle = try_dlopen(libnats_path);
		if (!_handle) {
			LM_ERR("nats_dl: dlopen('%s') failed: %s\n",
			       libnats_path, dlerror());
			return -1;
		}
		_path = libnats_path;
		goto loaded;
	}

	/*
	 * Env-var override is the operator's escape hatch when the
	 * default SONAME isn't on ld.so's search path (custom install
	 * prefix, side-by-side openssl + wolfssl libnats variants,
	 * etc.).  If set and the path fails, fall back to the default
	 * SONAME with an LM_WARN -- the operator gets a loud signal
	 * about the bad env var instead of a silent retry.
	 */
	env_override = getenv("NATS_DL_LIBNATS_PATH");
	if (env_override && *env_override) {
		_handle = try_dlopen(env_override);
		if (_handle) {
			_path = env_override;
			goto loaded;
		}
		LM_WARN("nats_dl: $NATS_DL_LIBNATS_PATH='%s' dlopen failed "
		        "(%s); falling back to default SONAME '%s'\n",
		        env_override, dlerror(), NATS_DL_DEFAULT_SONAME);
	}

	_handle = try_dlopen(NATS_DL_DEFAULT_SONAME);
	if (!_handle) {
		LM_ERR("nats_dl: dlopen('%s') failed: %s.  Install libnats "
		       "(libnats-dev / libnats-devel) so the dev-package "
		       "symlink is on ld.so's search path, or set "
		       "$NATS_DL_LIBNATS_PATH to an explicit libnats path.\n",
		       NATS_DL_DEFAULT_SONAME, dlerror());
		return -1;
	}
	_path = NATS_DL_DEFAULT_SONAME;

loaded:

	/*
	 * Refuse a libnats whose major.minor differs from the headers we
	 * were compiled against BEFORE touching any of its functions: the
	 * struct layouts the calls below pass by pointer are version
	 * specific.  An explicitly chosen library that fails the check is
	 * an operator error, so there is no fallback to another library.
	 */
	if (nats_dl_check_version(_handle, _path) < 0) {
		dlclose(_handle);
		_handle = NULL;
		_path   = NULL;
		return -1;
	}

	/*
	 * Populate every function pointer.  The X-macro expansion below
	 * matches the one in nats_dl.h; if a libnats function we use is
	 * absent from the loaded SO (wrong libnats version, build option
	 * removed, etc.), this loop fails closed -- the table is left
	 * with NULL entries that would crash on first call -- so we
	 * dlclose and return -1 to keep the call sites safe.
	 */
	memset(&nats_dl, 0, sizeof(nats_dl));
#define NATS_DL_FN(sym) \
	do { \
		nats_dl.sym = (__typeof__(nats_dl.sym)) dlsym(_handle, #sym); \
		if (!nats_dl.sym) { \
			const char *_dlerr = dlerror(); \
			(void)_dlerr; /* LM_ERR is a no-op in unit builds */ \
			LM_ERR("nats_dl: '%s' missing required libnats " \
			       "symbol '%s' (%s)\n", _path, #sym, \
			       _dlerr ? _dlerr : "no error string"); \
			dlclose(_handle); \
			_handle = NULL; \
			_path   = NULL; \
			memset(&nats_dl, 0, sizeof(nats_dl)); \
			return -1; \
		} \
	} while (0);
#include "nats_dl_table.def"
#undef NATS_DL_FN

	_real = nats_dl;
	nats_dl.kvStore_Get = t_kvStore_Get;
	nats_dl.kvStore_Put = t_kvStore_Put;
	nats_dl.kvStore_Delete = t_kvStore_Delete;
	nats_dl.kvStore_CreateString = t_kvStore_CreateString;
	nats_dl.kvStore_UpdateString = t_kvStore_UpdateString;
	nats_dl.kvStore_CreateWithTTL = t_kvStore_CreateWithTTL;
	nats_dl.kvStore_KeysWithFilters = t_kvStore_KeysWithFilters;
	nats_dl.kvStore_Keys = t_kvStore_Keys;
	nats_dl.js_KeyValue = t_js_KeyValue;
	nats_dl.js_CreateKeyValue = t_js_CreateKeyValue;
	nats_dl.js_PublishMsg = t_js_PublishMsg;
	nats_dl.js_GetStreamInfo = t_js_GetStreamInfo;
	nats_dl.js_DirectGetMsg = t_js_DirectGetMsg;
	LM_INFO("nats_dl: loaded '%s'; %zu libnats symbols resolved\n",
	        _path, sizeof(nats_dl) / sizeof(void *));
	return 0;
}

void nats_dl_unload(void)
{
	if (_handle) {
		dlclose(_handle);
		_handle = NULL;
		_path   = NULL;
		memset(&nats_dl, 0, sizeof(nats_dl));
	}
}

int nats_dl_is_loaded(void)
{
	return _handle != NULL;
}

const char *nats_dl_path(void)
{
	return _path;
}

#ifdef UNIT_TESTS
static nats_dl_funcs_t _test_saved_table;
static void           *_test_saved_handle;
static const char     *_test_saved_path;
static int             _test_fake_on;

void nats_dl_test_fake(int on)
{
	if (on && !_test_fake_on) {
		_test_saved_table  = nats_dl;
		_test_saved_handle = _handle;
		_test_saved_path   = _path;
		memset(&nats_dl, 0, sizeof(nats_dl));
		/* never passed to dlsym / dlclose: restored before any unload */
		_handle = &_test_saved_table;
		_path   = "unit-test fakes";
		_test_fake_on = 1;
	} else if (!on && _test_fake_on) {
		nats_dl = _test_saved_table;
		_handle = _test_saved_handle;
		_path   = _test_saved_path;
		_test_fake_on = 0;
	}
}
#endif
