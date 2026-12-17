# Makefile for rust_concurrent_calls.so, a Rust contrib module.
#
# Cargo builds the module as a cdylib in the shared workspace target dir
# (modules-contrib/target); the .so is copied here for the install targets.
#
# Build, from the top of the source tree:
#   make modules=modules-contrib/rust_concurrent_calls modules-contrib
#
# Without a Rust toolchain the module is skipped, like the NATS modules
# without libnats.

include ../../Makefile.defs
auto_gen=
NAME=rust_concurrent_calls.so

CARGO := $(shell command -v cargo 2>/dev/null)

ifeq ($(CARGO),)
$(info [skip] $(NAME) — Rust toolchain (cargo) not found, see modules-contrib/rust/README.md)
.PHONY: all clean proper install install_module_custom modules
all clean proper install install_module_custom modules: ; @true
else

OPENSIPS_ROOT=$(shell cd ../.. && pwd)
RUST_TARGET=$(CURDIR)/../target/release

.PHONY: all clean proper install_module_custom FORCE

all: $(NAME)

# cargo tracks the sources itself, so always hand off to it
$(NAME): FORCE
	@echo "Building Rust module $(NAME)..."
	@cd $(CURDIR)/.. && \
		OPENSIPS_SRC_DIR=$(OPENSIPS_ROOT) \
		$(CARGO) build --release -p $(subst _,-,$(basename $(NAME)))
	@cp $(RUST_TARGET)/librust_concurrent_calls.so $(CURDIR)/$(NAME)
	@echo "$(NAME) built successfully"

clean:
	-@rm -f $(NAME)

proper: clean

install_module_custom:
	@true

endif
