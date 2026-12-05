#ifndef SNIQ_ENGINE_H
#define SNIQ_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "addr.h"
#include "config.h"
#include "flow.h"
#include "quic.h"
#include "table.h"

#define QUIC_CLEAN_MAX 65536
#define HOST_MAX_LEN 255

typedef struct {
	uint32_t tag, ms;
} seen_slot;

typedef struct {
	config cfg;
	table *tbl;
	flowtab flows;
	quictab quic;
	locals *local_addrs;
	bool trace;
	uint8_t *scratch, *qclean, *qdefrag;
	seen_slot *seen;
	uint64_t pkts, parse_fail, local_dst, flow_skip, flow_dead, quic_skip, quic_dead, drops;
	uint64_t observations, logged, dups;
	uint64_t started_ms;
} engine;

bool engine_init(engine *e, const config *c, char *err, size_t errcap);
void engine_close(engine *e);
void engine_config(engine *e, const config *c);
void engine_input(engine *e, const uint8_t *buf, size_t len, uint16_t protocol, int pkttype);
void engine_tick(engine *e, uint64_t now);
size_t engine_memory(const engine *e);

#endif
