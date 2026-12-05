#include "quic.h"

#include "util.h"

#include <stdlib.h>
#include <string.h>

static uint32_t cid_hash(const uint8_t *cid, int len)
{
	uint32_t h = (uint32_t)len * 0x9e3779b9u;
	for (int i = 0; i < len; i++)
		h = hash32(h ^ (uint32_t)cid[i] ^ ((uint32_t)i << 11));
	return h;
}

static uint32_t evict(quictab *t)
{
	qsession *best = NULL;
	for (int i = 0; i < 8; i++) {
		t->rng = t->rng * 1664525u + 1013904223u;
		qsession *s = &t->slots[t->rng % (uint32_t)t->max];
		if (s->state != QUIC_FREE && (!best || s->last_ms < best->last_ms))
			best = s;
	}
	if (!best)
		return 0;
	uint32_t id = (uint32_t)(best - t->slots) + 1;
	uint32_t *p = &t->buckets[best->hash & (t->nbuckets - 1)];
	while (*p != id)
		p = &t->slots[*p - 1].next;
	*p = best->next;
	free(best->plain);
	best->plain = NULL;
	best->state = QUIC_FREE;
	t->freelist[t->nfree++] = id;
	return id;
}

bool quictab_init(quictab *t, int max, int idle_ms)
{
	memset(t, 0, sizeof *t);
	if (max <= 0 || idle_ms <= 0)
		return false;
	t->max = max;
	t->idle_ms = idle_ms;
	t->nbuckets = 64;
	while (t->nbuckets < (uint32_t)max * 2u)
		t->nbuckets *= 2;
	t->slots = calloc((size_t)max, sizeof *t->slots);
	t->buckets = calloc(t->nbuckets, sizeof *t->buckets);
	t->freelist = malloc((size_t)max * sizeof *t->freelist);
	if (!t->slots || !t->buckets || !t->freelist) {
		quictab_close(t);
		return false;
	}
	for (uint32_t i = (uint32_t)max; i > 0; i--)
		t->freelist[t->nfree++] = i;
	t->rng = (uint32_t)now_ms() | 1;
	return true;
}

void quictab_close(quictab *t)
{
	if (t->slots)
		for (int i = 0; i < t->max; i++)
			free(t->slots[i].plain);
	free(t->slots);
	free(t->buckets);
	free(t->freelist);
	memset(t, 0, sizeof *t);
}

void quictab_expire(quictab *t, uint64_t now)
{
	for (int i = 0; i < t->max; i++) {
		qsession *s = &t->slots[i];
		if (s->state == QUIC_FREE || now - s->last_ms < (uint64_t)t->idle_ms)
			continue;
		uint32_t id = (uint32_t)i + 1;
		uint32_t *p = &t->buckets[s->hash & (t->nbuckets - 1)];
		while (*p && *p != id)
			p = &t->slots[*p - 1].next;
		if (*p == id)
			*p = s->next;
		free(s->plain);
		s->plain = NULL;
		s->state = QUIC_FREE;
		t->freelist[t->nfree++] = id;
	}
}

size_t quictab_mem(const quictab *t)
{
	size_t n = (size_t)t->max * sizeof(qsession) + t->nbuckets * sizeof *t->buckets + (size_t)t->max * sizeof *t->freelist;
	for (int i = 0; i < t->max; i++)
		n += t->slots[i].plain_cap;
	return n;
}

qsession *quictab_get(quictab *t, const uint8_t *cid, int len, uint64_t now, bool create)
{
	uint32_t h = cid_hash(cid, len);
	uint32_t *head = &t->buckets[h & (t->nbuckets - 1)];
	for (uint32_t id = *head; id; id = t->slots[id - 1].next) {
		qsession *s = &t->slots[id - 1];
		if (s->hash == h && s->cid_len == len && !memcmp(s->cid, cid, (size_t)len)) {
			s->last_ms = now;
			return s;
		}
	}
	if (!create)
		return NULL;
	uint32_t id;
	if (t->nfree)
		id = t->freelist[--t->nfree];
	else if (!(id = evict(t)))
		return NULL;
	qsession *s = &t->slots[id - 1];
	memset(s, 0, sizeof *s);
	s->hash = h;
	s->cid_len = (uint8_t)len;
	memcpy(s->cid, cid, (size_t)len);
	s->last_ms = now;
	s->state = QUIC_PENDING;
	s->next = *head;
	*head = id;
	return s;
}

bool quic_session_push(qsession *s, const uint8_t *data, size_t len)
{
	if (s->state != QUIC_PENDING || s->plain_len + len > QUIC_PLAIN_MAX)
		return false;
	if (s->plain_len + len > s->plain_cap) {
		size_t nc = s->plain_cap ? s->plain_cap : 2048;
		while (nc < s->plain_len + len)
			nc *= 2;
		uint8_t *nb = realloc(s->plain, nc);
		if (!nb)
			return false;
		s->plain = nb;
		s->plain_cap = (uint16_t)nc;
	}
	memcpy(s->plain + s->plain_len, data, len);
	s->plain_len = (uint16_t)(s->plain_len + len);
	return true;
}

void quic_session_stop(qsession *s, int state)
{
	free(s->plain);
	s->plain = NULL;
	s->plain_cap = 0;
	s->plain_len = 0;
	s->state = (uint8_t)state;
}
