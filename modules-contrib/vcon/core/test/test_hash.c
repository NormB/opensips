#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include "check.h"
#include "../vcon_hash.h"

static void hash_ok(const unsigned char *data, size_t n, const char *want)
{
	char path[] = "/tmp/vcon-hash-test-XXXXXX", out[VCON_HASH_STRLEN + 1];
	int fd = mkstemp(path);

	CHECK(fd >= 0);
	CHECK(write(fd, data, n) == (ssize_t)n);
	/* the hash must not depend on the current file offset */
	CHECK(vcon_hash_fd(fd, out) == 0);
	CHECK_STR(out, want);
	CHECK(strlen(out) == VCON_HASH_STRLEN);
	close(fd);
	unlink(path);
}

void test_hash(void)
{
	/* expected values from Python hashlib + base64.urlsafe_b64encode, '=' stripped */
	hash_ok((const unsigned char *)"", 0,
		"sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg_SpIdNs6c5H0NE8XYXysP-DGNKHfuwvY7kxvUdBeoGlODJ6-SfaPg");
	hash_ok((const unsigned char *)"abc", 3,
		"sha512-3a81oZNherrMQXNJriBBMRLm-k6JqX6iCp7u5ktV05ohkpkqJ0_BqDa6PCOj_uu9RU1EI2Q86A4qmslPpUyknw");
	hash_ok((const unsigned char *)"a\0b\\\"\r\n", 7,
		"sha512-rQkOUBEui19jvySjcKDyLjqW6Xuxe1BQY1lcjYL0ZYlN5NSKHvYHlswvqAnPilyjsZoGf5mz9DbPrzhq0cYScw");
	/* larger than the read buffer, not a multiple of it */
	{
		size_t n = 256 * 4097, i;
		unsigned char *big = malloc(n);
		for (i = 0; i < n; i++)
			big[i] = (unsigned char)i;
		hash_ok(big, n,
			"sha512-KvHKCmqPg1tVbGXu5ue73aXoJR9RFzUSkacD819YXnruIl9sIbB8lHXo67-9IQ4SDZfdwdjoHxCpfe8cMd-VFA");
		free(big);
	}
	/* a bad descriptor is an error, not a hash of nothing */
	{
		char out[VCON_HASH_STRLEN + 1];
		CHECK(vcon_hash_fd(-1, out) == -1);
	}
}
