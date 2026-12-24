/*
 * Copyright (C) 2026 OpenSIPS Solutions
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
 * The settings of the tls_mgm domain "nats" reach libnats, as a file or as
 * the PEM text of a domain kept in a database; a setting that libnats
 * cannot take is refused or reported.  The real pool against the fake
 * libnats of nats_ut_fake.c and a fake tls_mgm.
 */

#include <tap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../../modules/tls_mgm/api.h"
#include "../nats_pool.h"

#include "nats_ut.h"
#include "nats_ut_fake.h"

#define PEM "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
#define KEY "-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n"

static struct tls_domain dom;
static struct tls_mgm_binds binds;

static struct tls_domain *f_find(str *name) { (void)name; return &dom; }
static void f_release(struct tls_domain *d) { (void)d; }

static int connect_tls(void)
{
	binds.find_client_domain_name = f_find;
	binds.release_domain = f_release;
	nats_pool_set_tls_api(&binds);
	return nats_pool_register("tls://h:4222", "test", 0, 0) == 0
		&& nats_pool_get() != NULL;
}

static void domain(void)
{
	memset(&dom, 0, sizeof dom);
	dom.verify_cert = 1;
	init_str(&dom.ca, "/x/ca.pem");
}

static int s_files(void)
{
	domain();
	init_str(&dom.cert, "/x/cert.pem");
	init_str(&dom.pkey, "/x/key.pem");
	return connect_tls() && !strcmp(nf.tls_ca_file, "/x/ca.pem")
		&& !strcmp(nf.tls_cert_file, "/x/cert.pem")
		&& !strcmp(nf.tls_key_file, "/x/key.pem")
		&& !nf.tls_ca_pem[0] && !nf.tls_cert_pem[0];
}

static int s_pem_text(void)
{
	domain();
	init_str(&dom.ca, PEM);
	init_str(&dom.cert, PEM);
	init_str(&dom.pkey, KEY);
	return connect_tls() && !strcmp(nf.tls_ca_pem, PEM)
		&& !strcmp(nf.tls_cert_pem, PEM) && !strcmp(nf.tls_key_pem, KEY)
		&& !nf.tls_ca_file[0] && !nf.tls_cert_file[0];
}

static int s_ca_list_and_directory(void)
{
	char dir[] = "/tmp/nats_ut_caXXXXXX", file[64];
	FILE *f;
	int good;

	if (!mkdtemp(dir))
		return 0;
	snprintf(file, sizeof file, "%s/a.pem", dir);
	if (!(f = fopen(file, "w")))
		return 0;
	fputs(PEM, f);
	fclose(f);
	domain();
	dom.ca_directory = dir;
	good = connect_tls() && !strcmp(nf.tls_ca_file, "/x/ca.pem")
		&& strstr(nf.tls_ca_pem, "BEGIN CERTIFICATE") != NULL;
	unlink(file);
	rmdir(dir);
	return good;
}

static int s_crl_refused(void)
{
	domain();
	dom.crl_directory = "/x/crl";
	return !connect_tls() && nf.n_connect == 0
		&& strstr(nats_ut_log(), "crl_directory") != NULL;
}

static int s_tls13_only_refused(void)
{
	domain();
	dom.method = TLS_USE_TLSv1_3;
	return !connect_tls() && nf.n_connect == 0
		&& strstr(nats_ut_log(), "only TLS 1.3") != NULL;
}

static int s_unused_reported(void)
{
	domain();
	dom.tls_ec_curve = "prime256v1";
	init_str(&dom.cert, "/x/cert.pem");
	return connect_tls() && strstr(nats_ut_log(), "ec_curve") != NULL
		&& strstr(nats_ut_log(), "only one of certificate") != NULL;
}

void nats_ut_pool_tls(void)
{
	nats_ut_run("CA, certificate and key files reach libnats", s_files);
	nats_ut_run("...and as PEM text, from a database", s_pem_text);
	nats_ut_run("ca_list and an own ca_directory: both are loaded",
		s_ca_list_and_directory);
	nats_ut_run("crl_directory: refused", s_crl_refused);
	nats_ut_run("TLS 1.3 only: refused", s_tls13_only_refused);
	nats_ut_run("ec_curve, a certificate without its key: warnings",
		s_unused_reported);
	nats_pool_set_tls_api(NULL);
}
