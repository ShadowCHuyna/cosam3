include config.mk
include tests/leaks/config.mk

.PHONY: leak-check leak-check-heaptrack

$(LEAK_BIN): $(LEAK_DIR)/leak_check.c $(LIB_STATIC)
	@echo "CC  $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $< -o $@ $(LIB_STATIC) $(LDFLAGS)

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