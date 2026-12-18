#include <stdio.h>
#include "check.h"
int t_run, t_fail;
void test_state(void);
void test_report(void);
void test_writer(void);
int main(void)
{
	test_state();
	test_report();
	test_writer();
	printf("shared tests: %d run, %d failed\n", t_run, t_fail);
	return t_fail ? 1 : 0;
}
