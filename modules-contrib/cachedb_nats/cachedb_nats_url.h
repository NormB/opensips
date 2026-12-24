/*
 * Copyright (C) 2025 OpenSIPS Solutions
 * Copyright (C) 2025 Norm Brandinger <n.brandinger@gmail.com>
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
 * cachedb_url -> NATS server list, for a cachedb_nats configured with
 * cachedb_url only (no nats_url).
 */

#ifndef CACHEDB_NATS_URL_H
#define CACHEDB_NATS_URL_H

#define CDBN_URL_BAD        -1   /* not a usable cachedb_url */
#define CDBN_URL_TLS_DOMAIN -2   /* tls_domain other than "nats" */
#define CDBN_URL_BUCKET     -3   /* path is not a valid bucket name */
#define CDBN_URL_OPTION     -4   /* an option other than tls_domain */

/* longest bucket name nats_pool_get_kv() takes (its buffer is 128 bytes) */
#define CDBN_BUCKET_MAX     127

/* the tls_mgm client domain the NATS pool takes its TLS settings from */
#define CDBN_TLS_DOMAIN "nats"

/*
 * Build the server list from "nats:group://[user:pass@]h1:p1,h2:p2/[db]
 * [?opts]": "nats://[user:pass@]h1:p1,nats://[user:pass@]h2:p2", with
 * tls:// instead when the options carry tls_domain=nats.  @url need not
 * be NUL-terminated.  Returns the length written to @out (NUL-terminated),
 * or CDBN_URL_BAD / CDBN_URL_TLS_DOMAIN / CDBN_URL_OPTION.
 */
int cdbn_url_to_servers(const char *url, int url_len, char *out, int out_size);

/* What is wrong, for the log (it holds nothing of the URL). */
const char *cdbn_url_error(int rc);

/* What a cachedb_url says about the servers; points into the URL. */
struct cdbn_url_parts {
	const char *userinfo;   /* "user:pass" or a token; NULL: none */
	int userinfo_len;
	const char *hosts;      /* "h1:p1,h2:p2" */
	int hosts_len;
	int tls;                /* tls_domain=nats */
};

/* Returns 0, or as cdbn_url_to_servers(). */
int cdbn_url_parts(const char *url, int url_len, struct cdbn_url_parts *p);

/*
 * Only the nats_url, or the first cachedb_url of this module, supplies the
 * servers: warn (once per URL, in one process) when @url names a server or
 * credentials the NATS modules do not use, or TLS and they do not use it.
 * In cachedb_nats.c, for nats_cachedb_init().
 */
void cdbn_url_check_servers(const char *url, int url_len);

/*
 * The KV bucket the URL names: its path, "nats:group://[cred@]hosts/bucket
 * [?opts]", cut at the same places as in cdbn_url_to_servers().  The core
 * parser's "database" is not used: it ends the authority at the first '/',
 * so a '/' in the user, password or token turns the rest of the userinfo
 * into the "database".  A bucket is [A-Za-z0-9_-], 1 to CDBN_BUCKET_MAX
 * bytes (libnats' rule for the characters).
 *
 * On success returns 0 and sets @bucket / @bucket_len to the name inside
 * @url (not NUL-terminated), or @bucket_len to 0 (@bucket NULL) when the
 * URL has no path or only "/": the kv_bucket parameter applies.  Returns
 * CDBN_URL_BAD for an unusable URL, CDBN_URL_BUCKET for an invalid name,
 * CDBN_URL_TLS_DOMAIN / CDBN_URL_OPTION for the options.
 * Nothing is logged here: callers must not print the URL.
 */
int cdbn_url_bucket(const char *url, int url_len, const char **bucket,
		int *bucket_len);

#endif
