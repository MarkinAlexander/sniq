#ifndef SNIQ_CONFIG_H
#define SNIQ_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "addr.h"
#include "json.h"

#define PORTS_MAX 32
#define INTERFACES_MAX 16

typedef struct {
	uint16_t v[PORTS_MAX];
	int n;
} portset;

enum { PROTO_TLS = 1, PROTO_QUIC = 2, PROTO_HTTP = 4 };
enum { ORIGIN_LAN = 1, ORIGIN_ROUTER = 2, ORIGIN_BOTH = 3 };

typedef struct {
	char listen[64];
	char *interfaces[INTERFACES_MAX];
	int n_interfaces;
	bool lan_off;
	bool own_traffic;
	uint32_t skip_mark, skip_mask;
	portset tls, quic, http;
	int max_names, max_entries, max_addr_per_name, ttl, refresh;
	int flow_max, flow_idle_ms, flow_buf_limit, quic_max, quic_idle_ms;
	int api_max_conn;
	char state_file[256];
	bool capture_local_dst, allow_remote;
	char token[128];
	char pidfile[256];
} config;

void config_default(config *c);
void config_release(config *c);
bool config_load_file(config *c, const char *path, char *err, size_t errcap);
bool config_apply_json(config *c, const jval *root, char *err, size_t errcap);
bool config_validate(const config *c, char *err, size_t errcap);
void config_json(const config *c, jout *o);
bool parse_portset(portset *ps, const char *csv, char *err, size_t errcap);
int portset_has(const portset *ps, uint16_t port);
bool split_hostport(const char *s, char *host, size_t hostcap, uint16_t *port);

#endif
