# Standalone tests for the proxy-independent vcon core.
CC ?= cc
CFLAGS ?= -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
CORE = $(wildcard ../vcon_*.c)
TESTS = $(wildcard test_*.c)

run: manifest-check test_core
	rm -rf out && ./test_core
	python3 -I check_vcon.py

test_core: main.c $(TESTS) $(CORE) $(wildcard ../*.h) check.h
	$(CC) $(CFLAGS) -o $@ main.c $(TESTS) $(CORE) $(LDLIBS) -lcrypto

clean:
	rm -rf test_core out
# core/ and shared/ are identical in the OpenSIPS and Kamailio modules
# (README section 13).  Each has a MANIFEST pinning every file, so a change
# made in one tree and not the other shows up.
manifest-check:
	@for d in .. ../../shared; do \
		(cd $$d && sha256sum --strict --quiet -c MANIFEST) || exit 1; \
		test "$$(cd $$d && ls vcon_*.c vcon_*.h | sort)" = "$$(cd $$d && awk '{print $$2}' MANIFEST | sort)" \
			|| { echo "$$d/MANIFEST does not list exactly its files"; exit 1; }; \
	done
	@echo "core and shared MANIFESTs match"

manifest:
	for d in .. ../../shared; do (cd $$d && sha256sum $$(ls vcon_*.c vcon_*.h | sort) > MANIFEST); done

.PHONY: run clean manifest manifest-check
