#include "check.h"
int t_run, t_fail;
void test_b64(void);
void test_json(void);
void test_uuid(void);
void test_name(void);
void test_seq(void);
void test_media(void);
void test_hash(void);
void test_build(void);
int main(void)
{
	test_b64();
	test_json();
	test_uuid();
	test_name();
	test_seq();
	test_media();
	test_hash();
	test_build();
	printf("core tests: %d run, %d failed\n", t_run, t_fail);
	return t_fail ? 1 : 0;
}
