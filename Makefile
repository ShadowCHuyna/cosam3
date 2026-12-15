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

COSAM3_CFLAGS   = -D_GNU_SOURCE -I$(INC_DIR) -Iinclude -Ivendors/co

.PHONY: all clean test example lib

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

clean:
	@rm -rf $(BUILD_DIR)
