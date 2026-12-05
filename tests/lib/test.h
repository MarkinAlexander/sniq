#ifndef SNIQ_TEST_H
#define SNIQ_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #cond); exit(1); } } while (0)

extern int test_verbose;
#define SAY(...) do { if (test_verbose) { fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while (0)
#define TEST_INIT() do { test_verbose = getenv("SNIQ_TEST_VERBOSE") != NULL; } while (0)

#endif
