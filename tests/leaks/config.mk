LEAK_DIR        = tests/leaks
LEAK_BUILD_DIR  = $(BUILD_DIR)/tests/leaks
LEAK_BIN        = $(LEAK_BUILD_DIR)/leak_check
VALGRIND        ?= valgrind
VALGRIND_LEAK_FLAGS ?= --leak-check=full --show-leak-kinds=definite,indirect \
	--errors-for-leak-kinds=definite,indirect --undef-value-errors=no \
	--num-callers=30 --error-exitcode=99