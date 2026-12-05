#ifndef SNIQ_FLOW_H
#define SNIQ_FLOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "addr.h"

#define FLOW_PIECES_MAX 16
#define FLOW_WINDOW 16384
#define FLOW_BACK 8192

enum { FLOW_FREE, FLOW_COLLECT, FLOW_DONE, FLOW_DEAD };

typedef struct {
	uint8_t family;
	ipaddr src, dst;
	uint16_t sport, dport;
} flowkey;

typedef struct piece {
	int32_t rel;
	uint16_t off, len;
} piece;

typedef struct flow flow;
struct flow {
	uint32_t next;
	uint32_t hash;
	flowkey k;
	uint64_t last_ms;
	int32_t anchor;
	piece pc[FLOW_PIECES_MAX];
	uint16_t total, buf_cap;
	uint8_t state, anchored, origin, kinds, npieces;
	uint8_t *buf;
};

typedef struct {
	flow *slots;
	uint32_t *buckets, nbuckets;
	uint32_t *freelist, nfree;
	int max, idle_ms, buf_limit, buffered;
	uint32_t rng;
} flowtab;

bool flowtab_init(flowtab *t, int max, int idle_ms, int buf_limit);
void flowtab_close(flowtab *t);
void flowtab_expire(flowtab *t, uint64_t now);
size_t flowtab_mem(const flowtab *t);
flow *flowtab_get(flowtab *t, const flowkey *k, uint64_t now, bool create);
bool flow_put(flowtab *t, flow *f, uint32_t seq, const uint8_t *data, size_t len);
size_t flow_prefix(const flow *f, uint8_t *scratch, size_t cap, int32_t *start);
void flow_stop(flowtab *t, flow *f, int state);

#endif
