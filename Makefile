# ============================================================================
#  Radon 2 — build system
#
#    make              build everything into ./build (same layout as install)
#    make test         unit tests + end-to-end scenarios (tests/run.sh)
#    make install      PREFIX=/usr/local
#    make RELEASE=1    release version string (no -dev suffix)
# ============================================================================

CC      ?= gcc
BUILD   ?= build
PREFIX  ?= /usr/local

HASH    := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
ifeq ($(RELEASE),1)
SUFFIX  :=
else
SUFFIX  := -dev+$(HASH)
endif

BIN     := $(BUILD)/bin
LIB     := $(BUILD)/lib/rn2
INC     := $(BUILD)/include/rn2
OBJ     := $(BUILD)/obj

WARN    := -Wall -Wextra -Werror -Wshadow -Wno-missing-field-initializers
OPT     ?= -O2 -g
CORE_CFLAGS := -std=gnu11 $(WARN) $(OPT) -Iinclude -Isrc -D_GNU_SOURCE \
               -DRN2_BUILD_SUFFIX='"$(SUFFIX)"' -MMD -MP
# gcc turns copy/fill loops into memcpy/memset calls unless told not to; clang
# does not know the flag (scripts/check-runtime.sh catches any libc call).
cc-option    = $(shell $(CC) -Werror $(1) -x c -c /dev/null -o /dev/null 2>/dev/null && echo $(1))
RT_NOLIBCALL := $(call cc-option,-fno-tree-loop-distribute-patterns)
RT_CFLAGS   := -std=gnu11 $(WARN) -O2 -Iinclude -fPIC -ffreestanding -fno-builtin \
               -fno-stack-protector -fvisibility=hidden -ftls-model=initial-exec \
               $(RT_NOLIBCALL) -mgeneral-regs-only \
               -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-plt -MMD -MP

# ---------------------------------------------------------------- sources --
RT_COMMON   := sys.S forksrv.c
RT_SRC_OBJ  := $(addprefix $(OBJ)/rt/,$(addsuffix .o,$(RT_COMMON) cov.c))
RT_PRE_OBJ  := $(addprefix $(OBJ)/rt/,$(addsuffix .o,$(RT_COMMON) trap.c preload.c))
RT_BLOB_OBJ := $(addprefix $(OBJ)/rt/,$(addsuffix .o,blob_entry.S $(RT_COMMON) trap.c blob.c))

CORE_SRC    := $(wildcard src/core/*/*.c src/core/*/*.S src/bin/*.c)
CORE_OBJ    := $(patsubst src/%,$(OBJ)/%.o,$(CORE_SRC))
CORE_LIB    := $(OBJ)/librn2core.a

TOOLS       := rn2-showmap rn2-tmin rn2-cmin
UNIT_SRC    := $(wildcard tests/unit/test_*.c)
UNIT_BIN    := $(patsubst tests/unit/%.c,$(BUILD)/tests/%,$(UNIT_SRC))

PROGRAMS    := $(BIN)/rn2 $(BIN)/rn2-cc $(BIN)/rn2-c++ $(LIB)/as \
               $(addprefix $(BIN)/,$(TOOLS))
RUNTIME     := $(LIB)/rn2-rt.o $(LIB)/rn2-preload.so $(LIB)/rn2-inject.bin
HEADERS     := $(INC)/rn2.h

.PHONY: all clean test unit e2e install uninstall
all: $(RUNTIME) $(PROGRAMS) $(HEADERS)

# ---------------------------------------------------------------- runtime --
$(OBJ)/rt/%.c.o: src/rt/%.c
	@mkdir -p $(@D)
	$(CC) $(RT_CFLAGS) -c $< -o $@

$(OBJ)/rt/%.S.o: src/rt/%.S
	@mkdir -p $(@D)
	$(CC) $(RT_CFLAGS) -c $< -o $@

# Source mode runtime: one relocatable object, internals localised.
$(LIB)/rn2-rt.o: $(RT_SRC_OBJ)
	@mkdir -p $(@D)
	ld -r -o $@.tmp $^
	objcopy --localize-hidden $@.tmp $@
	@rm -f $@.tmp
	@bash scripts/check-runtime.sh rt $@

# Binary mode, dynamic targets.
$(LIB)/rn2-preload.so: $(RT_PRE_OBJ)
	@mkdir -p $(@D)
	$(CC) -shared -nostdlib -Wl,-z,noexecstack -Wl,--no-undefined-version -o $@ $^
	@bash scripts/check-runtime.sh preload $@

# Binary mode, static targets: flat position-independent blob.
$(LIB)/rn2-inject.bin: $(RT_BLOB_OBJ) src/rt/blob.ld
	@mkdir -p $(@D)
	@bash scripts/check-runtime.sh blob-objs $(RT_BLOB_OBJ)
	ld -nostdlib -static --no-warn-rwx-segments -T src/rt/blob.ld -o $(OBJ)/rt/blob.elf $(RT_BLOB_OBJ)
	objcopy -O binary -j .blob $(OBJ)/rt/blob.elf $@

# ------------------------------------------------------------- toolchain --
TOOL_CFLAGS := $(filter-out -MMD -MP,$(CORE_CFLAGS))

$(BIN)/rn2-cc: src/cc/cc.c include/rn2/version.h
	@mkdir -p $(@D)
	$(CC) $(TOOL_CFLAGS) -o $@ $<

$(BIN)/rn2-c++: $(BIN)/rn2-cc
	cp $< $@

$(LIB)/as: src/cc/as.c include/rn2/config.h
	@mkdir -p $(@D)
	$(CC) $(TOOL_CFLAGS) -o $@ $<

$(INC)/rn2.h: include/rn2/rn2.h
	@mkdir -p $(@D)
	cp $< $@

# ------------------------------------------------------------------ core --
$(OBJ)/%.c.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CORE_CFLAGS) -c $< -o $@

$(OBJ)/%.S.o: src/%.S
	@mkdir -p $(@D)
	$(CC) $(CORE_CFLAGS) -c $< -o $@

$(CORE_LIB): $(CORE_OBJ)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

$(BIN)/rn2: $(OBJ)/core/main.c.o $(CORE_LIB)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ -lm

$(BIN)/rn2-%: $(OBJ)/tools/%.c.o $(CORE_LIB)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ -lm

# ----------------------------------------------------------------- tests --
$(BUILD)/tests/test_%: tests/unit/test_%.c tests/unit/t.h $(CORE_LIB)
	@mkdir -p $(@D)
	$(CC) $(CORE_CFLAGS) -Itests/unit -o $@ $< $(CORE_LIB) -lm

unit: $(UNIT_BIN)
	@set -e; for t in $(UNIT_BIN); do $$t; done
	@RN2_NO_AVX2=1 $(BUILD)/tests/test_bitmap

e2e: all
	@bash tests/run.sh $(BUILD)

test: unit e2e

# --------------------------------------------------------------- install --
install: all
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib/rn2 $(DESTDIR)$(PREFIX)/include/rn2
	install -m 755 $(BIN)/rn2 $(BIN)/rn2-cc $(BIN)/rn2-c++ $(addprefix $(BIN)/,$(TOOLS)) $(DESTDIR)$(PREFIX)/bin/
	install -m 755 $(LIB)/as $(DESTDIR)$(PREFIX)/lib/rn2/
	install -m 644 $(RUNTIME) $(DESTDIR)$(PREFIX)/lib/rn2/
	install -m 644 $(HEADERS) $(DESTDIR)$(PREFIX)/include/rn2/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/rn2 $(DESTDIR)$(PREFIX)/bin/rn2-cc $(DESTDIR)$(PREFIX)/bin/rn2-c++
	rm -f $(addprefix $(DESTDIR)$(PREFIX)/bin/,$(TOOLS))
	rm -rf $(DESTDIR)$(PREFIX)/lib/rn2 $(DESTDIR)$(PREFIX)/include/rn2

clean:
	rm -rf $(BUILD)

-include $(shell find $(OBJ) -name '*.d' 2>/dev/null)
