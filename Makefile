VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CROSS ?=
CC := $(CROSS)gcc
BUILD ?= build
CFLAGS ?= -O2
LDFLAGS ?=
WERROR ?=
V ?=
Q := $(if $(V),,@)

WARN := -std=gnu11 -Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wpointer-arith -Werror=incompatible-pointer-types -Werror=int-conversion -Werror=int-to-pointer-cast -Werror=pointer-to-int-cast -Werror=implicit-function-declaration
DEFS := -DSNIQ_VERSION='"$(VERSION)"'
CFLAGS_ALL := $(WARN) $(WERROR) $(CFLAGS) $(DEFS) -Isrc -MMD -MP -ffunction-sections -fdata-sections -fno-common -fno-ident
LDFLAGS_ALL := $(LDFLAGS) -Wl,--gc-sections -Wl,--build-id=none
LDLIBS := -lpthread
TESTDEFS := -DSNIQ_TESTDATA='"$(CURDIR)/testdata"' -Itests/lib

SRCS := $(wildcard src/*.c) $(wildcard src/zapret2/*.c)
CRYPTO := $(wildcard src/zapret2/crypto/*.c)
TESTSRCS := $(wildcard tests/test_*.c)
OBJS = $(patsubst src/%.c,$(BUILD)/%.o,$(SRCS))
CROBJS = $(patsubst src/%.c,$(BUILD)/%.o,$(CRYPTO))
LIBOBJS = $(filter-out $(BUILD)/main.o,$(OBJS)) $(CROBJS) $(patsubst tests/lib/%.c,$(BUILD)/tests/%.o,$(wildcard tests/lib/*.c))
TESTS = $(patsubst tests/%.c,$(BUILD)/%,$(TESTSRCS))

all: $(BUILD)/sniq

$(BUILD)/sniq: $(OBJS) $(CROBJS)
	$(Q)echo "LD $@"
	$(Q)$(CC) $(CFLAGS_ALL) $(LDFLAGS_ALL) -o $@ $^ $(LDLIBS)

$(BUILD)/zapret2/crypto/%.o: src/zapret2/crypto/%.c
	@mkdir -p $(dir $@)
	$(Q)echo "CC $<"
	$(Q)$(CC) $(filter-out $(WARN),$(CFLAGS_ALL)) -w -c $< -o $@

$(BUILD)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(Q)echo "CC $<"
	$(Q)$(CC) $(CFLAGS_ALL) -c $< -o $@

$(BUILD)/tests/%.o: tests/lib/%.c
	@mkdir -p $(dir $@)
	$(Q)echo "CC $<"
	$(Q)$(CC) $(CFLAGS_ALL) $(TESTDEFS) -c $< -o $@

$(BUILD)/test_%: tests/test_%.c $(LIBOBJS)
	$(Q)echo "LD $@"
	$(Q)$(CC) $(CFLAGS_ALL) $(TESTDEFS) $(LDFLAGS_ALL) -o $@ $< $(LIBOBJS) $(LDLIBS)

$(BUILD)/tools/%: tests/tools/%.c $(LIBOBJS)
	@mkdir -p $(dir $@)
	$(Q)echo "LD $@"
	$(Q)$(CC) $(CFLAGS_ALL) $(TESTDEFS) $(LDFLAGS_ALL) -o $@ $< $(LIBOBJS) $(LDLIBS)

test:
	@$(MAKE) --no-print-directory BUILD=build/test CFLAGS="-O1 -g" WERROR=-Werror testbins runtests

sanitize:
	@$(MAKE) --no-print-directory BUILD=build/san CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined" WERROR=-Werror testbins runtests

runtests:
	@for t in $(TESTS); do echo "== $$t" && $$t || exit 1; done

testbins: $(TESTS)

tools: $(patsubst tests/tools/%.c,$(BUILD)/tools/%,$(wildcard tests/tools/*.c))

clean:
	rm -rf build

.PHONY: all test sanitize runtests testbins tools clean
.DELETE_ON_ERROR:
.SECONDARY:

-include $(shell find build -name '*.d' 2>/dev/null)
