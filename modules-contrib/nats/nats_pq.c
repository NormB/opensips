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

/* nats_pq.c -- see nats_pq.h */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nats_pq.h"

#ifdef NATS_HAVE_MLDSA
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#endif

/* what the server verifies a client's nonce signature with (FIPS 204
 * context string; ContextClientAuthNonceV1 of nats-io/nkeys) */
#define PQ_NONCE_CONTEXT  "NATS client auth nonce v1"

#define PQ_FILE_MAX   (256 * 1024)  /* an ML-DSA-87 .creds file is ~13 KB */
#define PQ_SEED_CHARS 61            /* base32 of header, seed and CRC */
#define PQ_HDR_LEN    4
#define PQ_SEED_LEN   32
#define PQ_RAW_LEN    (PQ_HDR_LEN + PQ_SEED_LEN + 2)

/* a wipe the compiler does not drop */
static void pq_wipe(void *p, size_t len)
{
	volatile unsigned char *v = p;

	while (len--)
		*v++ = 0;
}

/* The content of @file, NUL-terminated; *size is what to wipe. */
static char *pq_read_file(const char *file, size_t *size)
{
	FILE *f;
	char *buf;
	size_t len;

	f = fopen(file, "rb");
	if (!f)
		return NULL;
	/* no stdio buffer left behind with the seed in it */
	setvbuf(f, NULL, _IONBF, 0);
	buf = malloc(PQ_FILE_MAX + 1);
	if (!buf) {
		fclose(f);
		return NULL;
	}
	len = fread(buf, 1, PQ_FILE_MAX + 1, f);
	if (ferror(f) || len > PQ_FILE_MAX) {
		pq_wipe(buf, len);
		free(buf);
		buf = NULL;
	} else {
		buf[len] = '\0';
		*size = len;
	}
	fclose(f);
	return buf;
}

/* The next line that is not blank, without the surrounding white space;
 * NULL at the end. */
static const char *pq_next_line(const char **pos, size_t *len)
{
	const char *p = *pos, *end;

	p += strspn(p, " \t\r\n");
	if (!*p)
		return NULL;
	end = p + strcspn(p, "\r\n");
	*pos = end;
	while (end[-1] == ' ' || end[-1] == '\t')
		end--;
	*len = (size_t)(end - p);
	return p;
}

/* The user seed: the first line "SU...", as in libnats. */
static const char *pq_find_seed(const char *txt, size_t *len)
{
	const char *line;

	while ((line = pq_next_line(&txt, len)) != NULL)
		if (*len > 2 && line[0] == 'S' && line[1] == 'U')
			return line;
	return NULL;
}

static int pq_is_pq_seed(const char *seed, size_t len)
{
	return len > 4 && memcmp(seed, "SUPQ", 4) == 0;
}

/* Decode a "SUPQ<variant>..." seed into its 32 raw bytes.  Returns the
 * OpenSSL name of the variant, NULL if the seed is not valid. */
static const char *pq_decode_seed(const char *s, size_t len,
	unsigned char seed[PQ_SEED_LEN])
{
	unsigned char raw[PQ_RAW_LEN];
	const char *alg = NULL;
	uint32_t acc = 0;
	uint16_t crc = 0;
	int bits = 0, n = 0, i, j, v;

	if (len != PQ_SEED_CHARS)
		return NULL;
	switch (s[4]) {
	case '2': alg = "ML-DSA-44"; break;
	case '3': alg = "ML-DSA-65"; break;
	case '5': alg = "ML-DSA-87"; break;
	default:  return NULL;
	}

	for (i = 0; i < PQ_SEED_CHARS; i++) {
		if (s[i] >= 'A' && s[i] <= 'Z')
			v = s[i] - 'A';
		else if (s[i] >= '2' && s[i] <= '7')
			v = s[i] - '2' + 26;
		else
			goto bad;
		acc = (acc << 5) | (uint32_t)v;
		bits += 5;
		if (bits >= 8) {
			bits -= 8;
			raw[n++] = (unsigned char)(acc >> bits);
		}
	}
	/* the bits after the variant, and after the CRC, are zero */
	if ((raw[PQ_HDR_LEN - 1] & 0x7f) || (acc & ((1u << bits) - 1)))
		goto bad;

	/* CRC-16/XMODEM, little endian */
	for (i = 0; i < PQ_RAW_LEN - 2; i++) {
		crc ^= (uint16_t)(raw[i] << 8);
		for (j = 0; j < 8; j++)
			crc = (uint16_t)((crc & 0x8000) ? (crc << 1) ^ 0x1021 : crc << 1);
	}
	if (raw[PQ_RAW_LEN - 2] != (crc & 0xff) || raw[PQ_RAW_LEN - 1] != crc >> 8)
		goto bad;

	memcpy(seed, raw + PQ_HDR_LEN, PQ_SEED_LEN);
	pq_wipe(raw, sizeof(raw));
	pq_wipe(&acc, sizeof(acc));
	return alg;
bad:
	pq_wipe(raw, sizeof(raw));
	pq_wipe(&acc, sizeof(acc));
	return NULL;
}

#ifdef NATS_HAVE_MLDSA
/* Sign @msg; *sig is allocated with malloc().  Returns NULL or an error. */
static const char *pq_sign(const char *alg, unsigned char seed[PQ_SEED_LEN],
	const char *msg, unsigned char **sig, size_t *sig_len)
{
	OSSL_PARAM key_par[2], sig_par[2];
	EVP_PKEY_CTX *kctx = NULL;
	EVP_PKEY *key = NULL;
	EVP_MD_CTX *mctx = NULL;
	const char *err = NULL;
	const unsigned char *m = (const unsigned char *)msg;
	size_t m_len = strlen(msg);

	*sig = NULL;

	key_par[0] = OSSL_PARAM_construct_octet_string(
		OSSL_PKEY_PARAM_ML_DSA_SEED, seed, PQ_SEED_LEN);
	key_par[1] = OSSL_PARAM_construct_end();
	sig_par[0] = OSSL_PARAM_construct_octet_string(
		OSSL_SIGNATURE_PARAM_CONTEXT_STRING, PQ_NONCE_CONTEXT,
		sizeof(PQ_NONCE_CONTEXT) - 1);
	sig_par[1] = OSSL_PARAM_construct_end();

	kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
	if (!kctx) {
		err = "the OpenSSL library in use has no ML-DSA (3.5 or later "
			"is needed)";
		goto done;
	}
	if (EVP_PKEY_fromdata_init(kctx) <= 0 ||
			EVP_PKEY_fromdata(kctx, &key, EVP_PKEY_KEYPAIR, key_par) <= 0) {
		err = "OpenSSL refused the ML-DSA seed";
		goto done;
	}

	mctx = EVP_MD_CTX_new();
	if (!mctx || EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, key,
			sig_par) <= 0 ||
			EVP_DigestSign(mctx, NULL, sig_len, m, m_len) <= 0 ||
			(*sig = malloc(*sig_len)) == NULL ||
			EVP_DigestSign(mctx, *sig, sig_len, m, m_len) <= 0) {
		free(*sig);
		*sig = NULL;
		err = "the ML-DSA signature failed";
	}
done:
	EVP_MD_CTX_free(mctx);
	EVP_PKEY_free(key);
	EVP_PKEY_CTX_free(kctx);
	/* libnats reads the error queue of this thread for its TLS errors */
	if (err)
		ERR_clear_error();
	return err;
}
#else
static const char *pq_sign(const char *alg, unsigned char seed[PQ_SEED_LEN],
	const char *msg, unsigned char **sig, size_t *sig_len)
{
	return "the nats module was built without ML-DSA support (OpenSSL 3.5 "
		"or later is needed)";
}
#endif

static const char pq_err_read[] = "the file cannot be read";

/* Sign @msg with the seed of @file.  Returns the ML-DSA variant, or NULL
 * and *err (static text; NULL: no post-quantum seed in the file). */
static const char *pq_sign_file(const char *file, const char *msg,
	unsigned char **sig, size_t *sig_len, const char **err)
{
	unsigned char raw[PQ_SEED_LEN];
	const char *seed, *alg = NULL;
	char *txt;
	size_t size = 0, len = 0;

	*err = NULL;
	txt = pq_read_file(file, &size);
	if (!txt) {
		*err = pq_err_read;
		return NULL;
	}
	seed = pq_find_seed(txt, &len);
	if (seed && pq_is_pq_seed(seed, len)) {
		alg = pq_decode_seed(seed, len, raw);
		if (!alg)
			*err = "invalid post-quantum NKey seed";
		else
			*err = pq_sign(alg, raw, msg, sig, sig_len);
		pq_wipe(raw, sizeof(raw));
	}
	pq_wipe(txt, size);
	free(txt);
	return *err ? NULL : alg;
}

/* See nats_pq.h. */
const char *nats_pq_check_file(const char *file, const char **err)
{
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	const char *alg;

	alg = pq_sign_file(file, "startup check", &sig, &sig_len, err);
	free(sig);
	/* no seed seen: libnats says what is wrong with the file */
	if (*err == pq_err_read)
		*err = NULL;
	return alg;
}

/* See nats_pq.h. */
natsStatus nats_pq_sign_cb(char **err_txt, unsigned char **sig, int *sig_len,
	const char *nonce, void *closure)
{
	size_t len = 0;
	const char *err;

	*sig = NULL;
	*sig_len = 0;
	if (!pq_sign_file(closure, nonce ? nonce : "", sig, &len, &err)) {
		/* the file changed since startup */
		*err_txt = strdup(err ? err : "the file no longer holds a "
			"post-quantum seed: restart OpenSIPS to change the key type");
		return NATS_ERR;
	}
	*sig_len = (int)len;
	return NATS_OK;
}

/* See nats_pq.h. */
natsStatus nats_pq_jwt_cb(char **jwt, char **err_txt, void *closure)
{
	const char *pos, *line;
	char *txt;
	size_t size = 0, len = 0;

	*jwt = NULL;
	txt = pq_read_file(closure, &size);
	if (txt) {
		/* the JWT is the line after the first "-----BEGIN ..." */
		pos = txt;
		while ((line = pq_next_line(&pos, &len)) != NULL)
			if (len > 3 && memcmp(line, "---", 3) == 0)
				break;
		if (line && (line = pq_next_line(&pos, &len)) != NULL &&
				memcmp(line, "ey", 2) == 0)
			*jwt = strndup(line, len);
		pq_wipe(txt, size);
		free(txt);
	}
	if (!*jwt) {
		*err_txt = strdup("no user JWT found in the credentials file");
		return NATS_ERR;
	}
	return NATS_OK;
}
