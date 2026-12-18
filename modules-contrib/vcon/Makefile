# vcon module (README.md).  The proxy-independent core in core/ is shared
# with the Kamailio module and tested on its own: make -C core/test
include ../../Makefile.defs
auto_gen=
NAME=vcon.so
extra_sources=$(wildcard core/vcon_*.c shared/vcon_*.c)
LIBS+=-lcrypto -lmicrohttpd

include ../../Makefile.modules
