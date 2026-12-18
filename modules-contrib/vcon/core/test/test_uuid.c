#include <ctype.h>
#include "check.h"
#include "../vcon_uuid.h"

static void uuid_ok(unsigned long long ms, unsigned seq, const char *host, const char *want)
{
	vcon_uuid_host h;
	char out[VCON_UUID_LEN + 1];

	CHECK(vcon_uuid_host_init(&h, host, strlen(host)) == 0);
	vcon_uuid_format(&h, ms, seq, out);
	CHECK_STR(out, want);
}

void test_uuid(void)
{
	/* vectors computed independently from core-05 4.1.2:
	 * v7 layout, rand_b = high 62 bits of SHA-1(FQHN), version 8, variant 10 */
	uuid_ok(1797519600123ULL, 0, "sip.example.com", "01a28484-69fb-8000-826e-31e807de07dc");
	uuid_ok(1797519600123ULL, 4095, "sip.example.com", "01a28484-69fb-8fff-826e-31e807de07dc");
	uuid_ok(0, 1, "a", "00000000-0000-8001-a1bd-f90dfea969ff");
	uuid_ok(281474976710655ULL, 0x123, "proxy-1.example.net", "ffffffff-ffff-8123-87ed-84543311ace1");
	/* sequence beyond 12 bits is masked, never spills into version/variant */
	uuid_ok(1797519600123ULL, 4096, "sip.example.com", "01a28484-69fb-8000-826e-31e807de07dc");

	/* shape: lowercase hex, dashes at 8-13-18-23, version 8, variant 10xx */
	{
		vcon_uuid_host h;
		char out[VCON_UUID_LEN + 1];
		int i;
		vcon_uuid_host_init(&h, "x", 1);
		vcon_uuid_format(&h, 123456789, 77, out);
		CHECK(strlen(out) == 36);
		for (i = 0; i < 36; i++) {
			if (i == 8 || i == 13 || i == 18 || i == 23)
				CHECK(out[i] == '-');
			else
				CHECK(isxdigit((unsigned char)out[i]) && !isupper((unsigned char)out[i]));
		}
		CHECK(out[14] == '8');
		CHECK(strchr("89ab", out[19]) != NULL);
	}

	/* host names: empty and embedded NUL refused (would hash a different name) */
	{
		vcon_uuid_host h;
		CHECK(vcon_uuid_host_init(&h, "", 0) == -1);
		CHECK(vcon_uuid_host_init(&h, "a\0b", 3) == -1);
	}

	/* the UUID validator used on untrusted input (notify metadata, MI) */
	CHECK(vcon_uuid_valid("01a28484-69fb-8000-826e-31e807de07dc", 36) == 1);
	CHECK(vcon_uuid_valid("01A28484-69FB-8000-826E-31E807DE07DC", 36) == 0); /* we only emit lowercase */
	CHECK(vcon_uuid_valid("01a28484-69fb-8000-826e-31e807de07d", 35) == 0);
	CHECK(vcon_uuid_valid("01a28484-69fb-8000-826e-31e807de07dc0", 37) == 0);
	CHECK(vcon_uuid_valid("01a28484x69fb-8000-826e-31e807de07dc", 36) == 0);
	CHECK(vcon_uuid_valid("01a28484-69fb-8000-826e-31e807de07\0c", 36) == 0);
	CHECK(vcon_uuid_valid("../../../../../../etc/passwd/xxxxxxxx", 36) == 0);
	CHECK(vcon_uuid_valid("", 0) == 0);
}
