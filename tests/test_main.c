/*
 * Test runner.  Exactly one translation unit in the test binary must define
 * CO_IMPLEMENTATION for co.h; this is that unit.
 */
#define CO_IMPLEMENTATION
#include "co.h"

#include <check.h>

#include "test_common.h"

#include <stdio.h>
#include <stdlib.h>

Suite *test_transport_suite(void);
Suite *test_protocol_suite(void);
Suite *test_i2pd_suite(void);

int test_i2pd_start(void);
void test_i2pd_stop(void);

int main(void) {
  SRunner *sr;
  Suite *i2pd_suite;
  int failed;

  test_i2pd_start();

  sr = srunner_create(test_transport_suite());
  srunner_add_suite(sr, test_protocol_suite());

  i2pd_suite = test_i2pd_suite();
  if (i2pd_suite != NULL) {
    srunner_add_suite(sr, i2pd_suite);
  } else {
    fprintf(stderr,
            "external SAM not available; skipping i2pd integration tests\n");
  }

  srunner_run_all(sr, CK_NORMAL);
  failed = srunner_ntests_failed(sr);
  srunner_free(sr);

  test_i2pd_stop();

  return (failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}
