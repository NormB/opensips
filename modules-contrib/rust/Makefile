# Makefile for in-tree OpenSIPS build system integration.
#
# rust.so — the rust_exec() runtime module.
#
# This follows the tls_wolfssl pattern: Cargo produces a static library,
# which the OpenSIPS Makefile links into a .so.
#
# Build, from the top of the source tree:
#   make modules=modules-contrib/rust modules-contrib
#
# Without a Rust toolchain the module is skipped, like the NATS modules
# without libnats.

include ../../Makefile.defs
auto_gen=
NAME=rust.so

CARGO := $(shell command -v cargo 2>/dev/null)

ifeq ($(CARGO),)
$(info [skip] $(NAME) — Rust toolchain (cargo) not found, see modules-contrib/rust/README.md)
.PHONY: all clean proper install modules
all clean proper install modules: ; @true
else

# ── Cargo build ───────────────────────────────────────────────────────
# The workspace root is at modules-contrib/Cargo.toml (one level up).
# Target dir is at modules-contrib/target/ (shared across all Rust modules).
OPENSIPS_ROOT=$(shell cd ../.. && pwd)
RUST_TARGET=$(CURDIR)/../target/release
RUST_LIB=$(RUST_TARGET)/libopensips_mod_rust.a

# ── Linking ───────────────────────────────────────────────────────────
LIBS += -Wl,--whole-archive $(RUST_LIB) -Wl,--no-whole-archive \
    -lpthread -ldl -lm -lssl -lcrypto -lgcc_s
DEPS += $(RUST_LIB)

include ../../Makefile.modules

# ── Build the Rust library via Cargo ──────────────────────────────────
RUST_SOURCES = $(wildcard $(CURDIR)/sdk/src/*.rs) \
               $(wildcard $(CURDIR)/src/*.rs $(CURDIR)/src/*/*.rs) \
               $(wildcard $(CURDIR)/common/src/*.rs) \
               $(CURDIR)/../Cargo.toml \
               $(CURDIR)/sdk/shim.c \
               $(CURDIR)/sdk/bindings.h.in

$(RUST_LIB): $(RUST_SOURCES)
	@echo "Building Rust module via Cargo..."
	$(Q)cd $(CURDIR)/.. && \
		OPENSIPS_SRC_DIR=$(OPENSIPS_ROOT) \
		$(CARGO) build --release --lib -p opensips-mod-rust
	@echo "Rust static library built: $(RUST_LIB)"

# ── Clean ─────────────────────────────────────────────────────────────
clean: clean-rust

.PHONY: clean-rust
clean-rust:
	-@rm -f $(RUST_LIB)

endif
