include config.mk

EXE_EXT     ?=

ifeq ($(PLATFORM),macos)
	$(error unsupported)
endif

ifeq ($(PLATFORM),windows)
	$(error unsupported)
endif

rwildcard = $(foreach dir,$(wildcard $(1:=/*)),     \
				$(call rwildcard,$(dir),$(2))	    \
				$(filter $(subst *,%,$(2)),$(dir)))

EXAMPLE         := $(patsubst %.c,%,$(notdir $(E)))
EXAMPLES        = $(wildcard $(EXAMPLES_DIR)/*.c)
EXAMPLE_NAMES   = $(patsubst $(EXAMPLES_DIR)/%.c,%,$(EXAMPLES))

LIB_SOURCES     = $(wildcard $(SRC_DIR)/*.c)
LIB_OBJECTS     = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(LIB_SOURCES))
LIB_STATIC      = $(LIB_PLATFORM_DIR)/lib$(LIB_NAME).a

TEST_SOURCES    = $(wildcard $(TEST_DIR)/*.c)
TEST_OBJECTS    = $(patsubst $(TEST_DIR)/%.c,$(TEST_BUILD_DIR)/%.o,$(TEST_SOURCES))
TEST_BIN        = $(TEST_BIN_DIR)/cosam3_tests$(EXE_EXT)
CHECK_CFLAGS   := $(shell pkg-config --cflags check)
CHECK_LIBS     := $(shell pkg-config --libs check)

LEAK_DIR        = tests/leaks
LEAK_BUILD_DIR  = $(BUILD_DIR)/tests/leaks
LEAK_BIN        = $(LEAK_BUILD_DIR)/leak_check
VALGRIND        ?= valgrind
VALGRIND_LEAK_FLAGS ?= --leak-check=full --show-leak-kinds=definite,indirect \
	--errors-for-leak-kinds=definite,indirect --undef-value-errors=no \
	--num-callers=30 --error-exitcode=99

COSAM3_CFLAGS   = -D_GNU_SOURCE -I$(INC_DIR) -Iinclude -Ivendors/co

.PHONY: all clean test example lib leak-check leak-check-heaptrack

all: lib test
	@echo "build complete"

dirs:
	@mkdir -p $(OBJ_DIR) $(BIN_DIR) $(LIB_PLATFORM_DIR) $(TEST_BUILD_DIR) $(TEST_BIN_DIR)


$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c
	@echo "CC  $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(COSAM3_CFLAGS) -c $< -o $@

$(LIB_STATIC): $(LIB_OBJECTS)
	@echo "AR  $@"
	@mkdir -p $(@D)
	$(AR) rcs $@ $^

lib: $(LIB_STATIC)
	@echo "lib complete: $<"


$(BIN_DIR)/%$(EXE_EXT): $(EXAMPLES_DIR)/%.c $(LIB_STATIC)
	@echo "CC  $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(COSAM3_CFLAGS) $< -o $@ $(LIB_STATIC) $(LDFLAGS)


ifeq ($(strip $(EXAMPLE)),)
example:
	@echo "'make example E=<name> [ARGS=<args>]'"
	@echo "examples: $(EXAMPLE_NAMES)"
	@exit 1
else
example: $(BIN_DIR)/$(EXAMPLE)$(EXE_EXT)
	./$< $(ARGS)
endif

$(TEST_BUILD_DIR)/%.o: $(TEST_DIR)/%.c $(TEST_DIR)/test_common.h
	@echo "CC  $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(CHECK_CFLAGS) $(COSAM3_CFLAGS) -I$(TEST_DIR) -c $< -o $@

$(TEST_BIN): $(TEST_OBJECTS) $(LIB_STATIC)
	@echo "LD  $@"
	@mkdir -p $(@D)
	$(CC) $(TEST_OBJECTS) $(LIB_STATIC) $(CHECK_LIBS) -o $@ $(LDFLAGS)

ifeq ($(strip $(TEST_SOURCES)),)
test:
	@echo "no tests yet"
else
test: $(TEST_BIN)
	./$(TEST_BIN)
endif

$(LEAK_BIN): $(LEAK_DIR)/leak_check.c $(LIB_STATIC)
	@echo "CC  $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(COSAM3_CFLAGS) $< -o $@ $(LIB_STATIC) $(LDFLAGS)

# --undef-value-errors=no is required: co.h swaps stacks and uses io_uring,
# which otherwise causes false uninitialised-value reports under Valgrind.
leak-check: $(LEAK_BIN) $(TEST_BIN)
	$(VALGRIND) $(VALGRIND_LEAK_FLAGS) --track-fds=yes $(LEAK_BIN)
	CK_FORK=no CK_RUN_SUITE=transport $(VALGRIND) $(VALGRIND_LEAK_FLAGS) --track-fds=yes $(TEST_BIN)
	CK_FORK=no CK_RUN_SUITE=protocol $(VALGRIND) $(VALGRIND_LEAK_FLAGS) --track-fds=yes $(TEST_BIN)

# Record and print leaks without opening heaptrack_gui.  Use the file printed
# by heaptrack with `heaptrack_gui <file>` to inspect the allocation stacks.
leak-check-heaptrack: $(LEAK_BIN)
	@rm -rf $(LEAK_BUILD_DIR)/heaptrack
	@mkdir -p $(LEAK_BUILD_DIR)/heaptrack
	heaptrack --record-only -o $(LEAK_BUILD_DIR)/heaptrack/leak_check.%p $(LEAK_BIN)
	@f=$$(ls -t $(LEAK_BUILD_DIR)/heaptrack/leak_check.* 2>/dev/null | head -1); \
	if [ -z "$$f" ]; then echo "heaptrack output not found"; exit 1; fi; \
	out=$(LEAK_BUILD_DIR)/heaptrack/report.txt; \
	heaptrack_print -f "$$f" -l --suppressions $(LEAK_DIR)/heaptrack.supp > "$$out" 2>&1 || { cat "$$out"; exit 1; }; \
	cat "$$out"; \
	total=$$(sed -n 's/^total memory leaked: //p' "$$out" | tail -1); \
	if [ "$$total" != "0B" ]; then echo "heaptrack: leaked $$total"; exit 1; fi

clean:
	@rm -rf $(BUILD_DIR)
