# Standalone tests for the shared vcon layer (README section 13): the call
# table, media reports, the writer and the journal, against stand-ins for
# the proxy (sys_stub.h, glue.c).
CC ?= cc
CFLAGS ?= -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
SHARED = $(wildcard ../vcon_*.c)
CORE = $(wildcard ../../core/vcon_*.c)

run: test_shared
	rm -rf out && ./test_shared

test_shared: main.c glue.c $(wildcard test_*.c) $(SHARED) $(CORE) $(wildcard ../*.h ../../core/*.h) sys_stub.h t.h check.h
	$(CC) $(CFLAGS) -DVCON_SYS_H_FILE='"test/sys_stub.h"' -I.. -o $@ \
		main.c glue.c $(wildcard test_*.c) $(SHARED) $(CORE) -lcrypto

clean:
	rm -rf test_shared out

.PHONY: run clean
