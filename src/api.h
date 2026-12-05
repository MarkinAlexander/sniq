#ifndef SNIQ_API_H
#define SNIQ_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "engine.h"

typedef struct api api;

api *api_start(engine *e, const config *c, const char *sources, char *err, size_t errcap);
void api_update(api *a, const config *c, const char *sources);
void api_stop(api *a);

bool api_request(const char *listen, const char *method, const char *path, const char *token, char **body, size_t *len, int *status, int timeout_s);
bool api_stream(const char *listen, const char *path, const char *token);
bool api_send_all(int fd, const char *p, size_t n);

#endif
