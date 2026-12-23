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
 *
 * test_nats_pq.c -- ML-DSA (post-quantum) credentials (nats_pq.c): the
 * seeds come from nats-io/nkeys (raw seed 0x20..0x3f, as its test vector
 * "ml-dsa-44-user"), so the decoding is checked against another
 * implementation; the signatures are verified with OpenSSL under the
 * context string the server uses.  Then the pool: which libnats calls an
 * ML-DSA seed takes, and what is refused at startup.
 */

#include <tap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef NATS_HAVE_MLDSA
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#endif

#include "../../../sr_module.h"
#include "../nats_pool.h"
#include "../nats_pq.h"

#include "nats_ut.h"
#include "nats_ut_fake.h"

#define SEED_44 "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2"
#define SEED_65 "SUPQ3ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6L5W"
#define SEED_87 "SUPQ5ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H7MW6"
#define SEED_ED "SUACAIJCEMSCKJRHFAUSUKZMFUXC6MBRGIZTINJWG44DSOR3HQ6T4PY7UE"
#define CREDS(seed) \
	"-----BEGIN NATS USER JWT-----\r\neyJhbGciOiJ9.e30.c2ln\r\n" \
	"------END NATS USER JWT------\r\n\r\nSeeds are secrets.\r\n\r\n" \
	"-----BEGIN USER NKEY SEED-----\r\n" seed "\r\n" \
	"------END USER NKEY SEED------\r\n"

static char path[64] = "/tmp/natspqXXXXXX";

static void put(const char *txt)
{
	FILE *f = fopen(path, "w");

	if (!f || fputs(txt, f) < 0 || fclose(f) != 0)
		BAIL_OUT("cannot write the test file");
}

/* a post-quantum seed that must be refused, with a reason */
static int refused(const char *txt)
{
	const char *err = NULL;

	put(txt);
	return nats_pq_check_file(path, &err) == NULL && err != NULL &&
		!strstr(err, "SUPQ");
}

static int set(int (*setter)(unsigned int, void *), const char *v)
{
	return setter(STR_PARAM, (void *)v);
}

static int reg(void)
{
	return nats_pool_register("nats://127.0.0.1:4222", "test", 2000, 3);
}

static int s_bad_seed_refused(void)
{
	put("SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6AAA\n");
	return set(nats_pool_auth_creds_file_setter, path) == 0 &&
		reg() == -1 && strstr(nats_ut_log(), path) &&
		!strstr(nats_ut_log(), "SUPQ");
}

static int s_classical(void)
{
	put(CREDS(SEED_ED));
	return set(nats_pool_auth_creds_file_setter, path) == 0 &&
		reg() == 0 && nats_pool_get() != NULL &&
		nf.n_auth_calls == 1 && !nf.a_sig_cb && !strcmp(nf.a_creds, path);
}

#ifdef NATS_HAVE_MLDSA
/* does @sig verify under @context (NULL: none)? */
static int verifies(const char *alg, const char *msg, const char *context,
	const unsigned char *sig, int sig_len)
{
	unsigned char raw[32];
	OSSL_PARAM kp[2], sp[2];
	EVP_PKEY_CTX *kctx;
	EVP_PKEY *key = NULL;
	EVP_MD_CTX *m = EVP_MD_CTX_new();
	int i, ret;

	for (i = 0; i < 32; i++)
		raw[i] = (unsigned char)(0x20 + i);
	kp[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
		raw, sizeof(raw));
	kp[1] = sp[0] = sp[1] = OSSL_PARAM_construct_end();
	if (context)
		sp[0] = OSSL_PARAM_construct_octet_string(
			OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)context,
			strlen(context));
	kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
	ret = kctx && EVP_PKEY_fromdata_init(kctx) == 1 &&
		EVP_PKEY_fromdata(kctx, &key, EVP_PKEY_KEYPAIR, kp) == 1 &&
		EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, key, sp) == 1 &&
		EVP_DigestVerify(m, sig, sig_len, (const unsigned char *)msg,
			strlen(msg)) == 1;
	EVP_MD_CTX_free(m);
	EVP_PKEY_free(key);
	EVP_PKEY_CTX_free(kctx);
	return ret;
}

static void t_sign(const char *alg, const char *txt, int want_len)
{
	const char *err = "unset", *got;
	unsigned char *sig = NULL;
	char *etxt = NULL;
	int len = 0;

	put(txt);
	got = nats_pq_check_file(path, &err);
	ok(got && !strcmp(got, alg) && !err, "%s seed: recognized", alg);
	ok(nats_pq_sign_cb(&etxt, &sig, &len, "n0nce", path) == NATS_OK &&
		len == want_len, "%s: a signature of %d bytes", alg, want_len);
	ok(sig && verifies(alg, "n0nce", "NATS client auth nonce v1", sig, len),
		"%s: verifies under the client nonce context", alg);
	ok(sig && !verifies(alg, "n0nce", NULL, sig, len),
		"%s: does not verify without the context", alg);
	free(sig);
}

static int s_pq_nkey(void)
{
	put(SEED_44 "\n");
	return set(nats_pool_auth_nkey_setter, "UPQ2AFJB57GG") == 0 &&
		set(nats_pool_auth_nkey_seed_file_setter, path) == 0 &&
		reg() == 0 && nats_pool_get() != NULL && nf.n_auth_calls == 1 &&
		nf.a_sig_cb == nats_pq_sign_cb && !strcmp(nf.a_seed, path) &&
		!strcmp(nf.a_nkey, "UPQ2AFJB57GG");
}

static int s_pq_creds(void)
{
	put(CREDS(SEED_87));
	return set(nats_pool_auth_creds_file_setter, path) == 0 &&
		reg() == 0 && nats_pool_get() != NULL && nf.n_auth_calls == 1 &&
		nf.a_sig_cb == nats_pq_sign_cb && nf.a_jwt_cb == nats_pq_jwt_cb &&
		!strcmp(nf.a_creds, path) && !strcmp(nf.a_creds_seed, path);
}

static int s_pq_libnats_refuses(void)
{
	put(CREDS(SEED_44));
	nf.auth_status = NATS_INVALID_ARG;
	return set(nats_pool_auth_creds_file_setter, path) == 0 &&
		reg() == 0 && nats_pool_get() == NULL && nf.n_connect == 0;
}
#endif

void nats_ut_nats_pq(void)
{
	const char *err;
	char *jwt = NULL, *etxt = NULL;
	unsigned char *sig = NULL;
	int fd, len = 0;

	fd = mkstemp(path);
	if (fd < 0)
		BAIL_OUT("mkstemp failed");
	close(fd);

	/* left to libnats */
	err = "unset";
	put(SEED_ED "\n");
	ok(!nats_pq_check_file(path, &err) && !err, "Ed25519 seed: not post-quantum");
	err = "unset";
	put("");
	ok(!nats_pq_check_file(path, &err) && !err, "empty file: not post-quantum");

	/* refused */
	ok(refused("SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR3\n"),
		"non-canonical trailing bits: refused");
	ok(refused("SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KRA\n"),
		"wrong CRC: refused");
	ok(refused("SUPQ4ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2\n"),
		"unknown variant: refused");
	ok(refused("SUPQ2ABAEERCGJBFEYTSQ\n"), "truncated seed: refused");
	ok(refused(SEED_44 "A\n"), "seed too long: refused");

	/* the JWT of a credentials file */
	put(CREDS(SEED_44));
	ok(nats_pq_jwt_cb(&jwt, &etxt, path) == NATS_OK && jwt &&
		!strcmp(jwt, "eyJhbGciOiJ9.e30.c2ln"), "user JWT read, CRLF file");
	free(jwt);
	put(SEED_44 "\n");
	ok(nats_pq_jwt_cb(&jwt, &etxt, path) != NATS_OK && !jwt && etxt,
		"no JWT in the file: error with a reason");
	free(etxt);

	/* the file changed to another key type while running */
	etxt = NULL;
	put(SEED_ED "\n");
	ok(nats_pq_sign_cb(&etxt, &sig, &len, "n", path) != NATS_OK && !sig &&
		etxt && !strstr(etxt, "SUAC"), "seed replaced by an Ed25519 one: error");
	free(etxt);

	nats_ut_run("Ed25519 creds_file: still signed by libnats", s_classical);
	nats_ut_run("invalid post-quantum seed: startup refused, seed not logged",
		s_bad_seed_refused);

#ifdef NATS_HAVE_MLDSA
	t_sign("ML-DSA-44", SEED_44 "\n", 2420);
	t_sign("ML-DSA-65", "  " SEED_65, 3309);
	t_sign("ML-DSA-87", CREDS(SEED_87), 4627);
	nats_ut_run("ML-DSA nkey: natsOptions_SetNKey", s_pq_nkey);
	nats_ut_run("ML-DSA creds_file: natsOptions_SetUserCredentialsCallbacks",
		s_pq_creds);
	nats_ut_run("ML-DSA creds refused by libnats: no connection",
		s_pq_libnats_refuses);
#else
	ok(refused(SEED_44 "\n"), "built without ML-DSA: refused with a reason");
#endif

	unlink(path);
}
