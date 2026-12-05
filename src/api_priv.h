#ifndef SNIQ_API_PRIV_H
#define SNIQ_API_PRIV_H

#include "api.h"
#include "json.h"

#define HTTP_TIMEOUT_S 15

struct api {
	engine *e;
	int lfd;
	pthread_t thread;
	pthread_mutex_t mu, cfg_mu;
	int active, max_conn, stopping;
	config cfg;
	char *sources;
};

typedef struct {
	api *a;
	int fd;
} conn;

bool api_respond_json(int fd, int status, jout *o);
bool api_respond_error(int fd, int status, const char *msg);
bool api_qget(const char *query, const char *key, char *out, size_t cap);
bool api_stopping(api *a);
void api_dispatch(api *a, int fd, const char *method, const char *path, const char *query);

#endif
