#include <errno.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#include <openssl/evp.h>
#include "vcon_b64.h"
#include "vcon_hash.h"

int vcon_hash_fd(int fd, char out[VCON_HASH_STRLEN + 1])
{
	unsigned char buf[65536], md[EVP_MAX_MD_SIZE];
	unsigned int mdlen = 0;
	EVP_MD_CTX *ctx;
	off_t off = 0;
	ssize_t n;
	int rc = -1;

	if (fd < 0 || !(ctx = EVP_MD_CTX_new()))
		return -1;
	if (EVP_DigestInit_ex(ctx, EVP_sha512(), NULL) != 1)
		goto done;
	for (;;) {
		n = pread(fd, buf, sizeof buf, off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			goto done;
		}
		if (n == 0)
			break;
		if (EVP_DigestUpdate(ctx, buf, (size_t)n) != 1)
			goto done;
		off += n;
	}
	if (EVP_DigestFinal_ex(ctx, md, &mdlen) != 1 || mdlen != 64)
		goto done;
	memcpy(out, "sha512-", 7);
	if (vcon_b64url_encode(md, mdlen, out + 7, VCON_HASH_STRLEN + 1 - 7) != 86)
		goto done;
	rc = 0;
done:
	EVP_MD_CTX_free(ctx);
	return rc;
}
