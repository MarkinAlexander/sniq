#ifndef SNIQ_QUIC_H
#define SNIQ_QUIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define QUIC_PLAIN_MAX 16384

enum { QUIC_FREE, QUIC_PENDING, QUIC_DONE, QUIC_DEAD };

typedef struct qsession qsession;
struct qsession {
	uint32_t next;
	uint32_t hash;
	uint64_t last_ms;
	uint8_t cid[20];
	uint8_t state, origin, attempts, cid_len;
	uint16_t plain_len, plain_cap;
	uint8_t *plain;
};

typedef struct {
	qsession *slots;
	uint32_t *buckets, nbuckets;
	uint32_t *freelist, nfree;
	int max, idle_ms;
	uint32_t rng;
} quictab;

bool quictab_init(quictab *t, int max, int idle_ms);
void quictab_close(quictab *t);
void quictab_expire(quictab *t, uint64_t now);
size_t quictab_mem(const quictab *t);
qsession *quictab_get(quictab *t, const uint8_t *cid, int len, uint64_t now, bool create);
bool quic_session_push(qsession *s, const uint8_t *data, size_t len);
void quic_session_stop(qsession *s, int state);

#endif
