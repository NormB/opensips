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
 * nats_pq.h -- post-quantum (ML-DSA, FIPS 204) user seeds.
 *
 * nats-server 2.15.4 and later accept NKeys and user JWTs of the ML-DSA
 * family.  libnats (3.15 and before) signs the server's nonce with
 * Ed25519 only, so for a seed of the ML-DSA kind (SUPQ2..., SUPQ3...,
 * SUPQ5...) the nats module signs it itself, with OpenSSL 3.5 or later,
 * through the credential callbacks of libnats.  Ed25519 seeds stay with
 * libnats.
 *
 * libnats calls the callbacks from its own threads: they use libc memory
 * only and do not log.
 */

#ifndef NATS_PQ_H
#define NATS_PQ_H

#include <nats/nats.h>

/* Look at the user seed of @file (a .creds file or a seed file).
 * Returns the name of its ML-DSA variant after a trial signature, or
 * NULL: with *err set (static text) when the seed is post-quantum but
 * cannot be used, with *err NULL when it is not post-quantum (or there is
 * none), which is for libnats to deal with. */
const char *nats_pq_check_file(const char *file, const char **err);

/* natsSignatureHandler and natsUserJWTHandler; the closure is the path of
 * the seed or .creds file, read again at each connect. */
natsStatus nats_pq_sign_cb(char **err_txt, unsigned char **sig, int *sig_len,
	const char *nonce, void *closure);
natsStatus nats_pq_jwt_cb(char **jwt, char **err_txt, void *closure);

#endif /* NATS_PQ_H */
