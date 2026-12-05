#include "flow.h"

#include "util.h"

#include <stdlib.h>
#include <string.h>

static uint32_t key_hash(const flowkey *k)
{
	uint32_t h = hash32(k->family ^ ((uint32_t)k->sport << 16) ^ k->dport);
	for (int i = 0; i < 16; i += 4)
		h = hash32(h ^ ld32(k->src.b + i)) ^ hash32(ld32(k->dst.b + i) * 31u + (uint32_t)i);
	return h;
}

static bool key_eq(const flowkey *a, const flowkey *b)
{
	return a->family == b->family && a->sport == b->sport && a->dport == b->dport && addr_equal(&a->src, &b->src) && addr_equal(&a->dst, &b->dst);
}

static void release(flowtab *t, flow *f)
{
	if (f->buf) {
		free(f->buf);
		f->buf = NULL;
		t->buffered--;
	}
	f->buf_cap = 0;
	f->npieces = 0;
	f->total = 0;
}

static uint32_t evict(flowtab *t)
{
	flow *best = NULL;
	for (int i = 0; i < 8; i++) {
		t->rng = t->rng * 1664525u + 1013904223u;
		flow *f = &t->slots[t->rng % (uint32_t)t->max];
		if (f->state != FLOW_FREE && (!best || f->last_ms < best->last_ms))
			best = f;
	}
	if (!best)
		return 0;
	uint32_t id = (uint32_t)(best - t->slots) + 1;
	uint32_t *p = &t->buckets[best->hash & (t->nbuckets - 1)];
	while (*p != id)
		p = &t->slots[*p - 1].next;
	*p = best->next;
	release(t, best);
	best->state = FLOW_FREE;
	t->freelist[t->nfree++] = id;
	return id;
}

bool flowtab_init(flowtab *t, int max, int idle_ms, int buf_limit)
{
	memset(t, 0, sizeof *t);
	if (max <= 0 || idle_ms <= 0 || buf_limit < 0)
		return false;
	t->max = max;
	t->idle_ms = idle_ms;
	t->buf_limit = buf_limit;
	t->nbuckets = 64;
	while (t->nbuckets < (uint32_t)max * 2u)
		t->nbuckets *= 2;
	t->slots = calloc((size_t)max, sizeof *t->slots);
	t->buckets = calloc(t->nbuckets, sizeof *t->buckets);
	t->freelist = malloc((size_t)max * sizeof *t->freelist);
	if (!t->slots || !t->buckets || !t->freelist) {
		flowtab_close(t);
		return false;
	}
	for (uint32_t i = (uint32_t)max; i > 0; i--)
		t->freelist[t->nfree++] = i;
	t->rng = (uint32_t)now_ms() | 1;
	return true;
}

void flowtab_close(flowtab *t)
{
	if (t->slots)
		for (int i = 0; i < t->max; i++)
			free(t->slots[i].buf);
	free(t->slots);
	free(t->buckets);
	free(t->freelist);
	memset(t, 0, sizeof *t);
}

void flowtab_expire(flowtab *t, uint64_t now)
{
	for (int i = 0; i < t->max; i++) {
		flow *f = &t->slots[i];
		if (f->state == FLOW_FREE || now - f->last_ms < (uint64_t)t->idle_ms)
			continue;
		uint32_t id = (uint32_t)i + 1;
		uint32_t *p = &t->buckets[f->hash & (t->nbuckets - 1)];
		while (*p && *p != id)
			p = &t->slots[*p - 1].next;
		if (*p == id)
			*p = f->next;
		release(t, f);
		f->state = FLOW_FREE;
		t->freelist[t->nfree++] = id;
	}
}

size_t flowtab_mem(const flowtab *t)
{
	return (size_t)t->max * sizeof(flow) + t->nbuckets * sizeof *t->buckets + (size_t)t->max * sizeof *t->freelist;
}

flow *flowtab_get(flowtab *t, const flowkey *k, uint64_t now, bool create)
{
	uint32_t h = key_hash(k);
	uint32_t *head = &t->buckets[h & (t->nbuckets - 1)];
	for (uint32_t id = *head; id; id = t->slots[id - 1].next) {
		flow *f = &t->slots[id - 1];
		if (f->hash == h && key_eq(&f->k, k)) {
			f->last_ms = now;
			return f;
		}
	}
	if (!create)
		return NULL;
	uint32_t id;
	if (t->nfree)
		id = t->freelist[--t->nfree];
	else if (!(id = evict(t)))
		return NULL;
	flow *f = &t->slots[id - 1];
	memset(f, 0, sizeof *f);
	f->hash = h;
	f->k = *k;
	f->last_ms = now;
	f->state = FLOW_COLLECT;
	f->next = *head;
	*head = id;
	return f;
}

static void sort_pieces(const flow *f, const piece **s)
{
	for (int i = 0; i < f->npieces; i++) {
		int j = i;
		while (j > 0 && s[j - 1]->rel > f->pc[i].rel) {
			s[j] = s[j - 1];
			j--;
		}
		s[j] = &f->pc[i];
	}
}

static bool add_piece(flowtab *t, flow *f, int32_t rel, const uint8_t *data, size_t len)
{
	if (f->npieces == FLOW_PIECES_MAX || f->total + len > FLOW_WINDOW)
		return false;
	if (!f->buf) {
		if (t->buffered >= t->buf_limit)
			return false;
		f->buf_cap = 2048;
		if (!(f->buf = malloc(f->buf_cap)))
			return false;
		t->buffered++;
	}
	while (f->buf_cap < f->total + len) {
		uint16_t nc = f->buf_cap * 2;
		uint8_t *nb = realloc(f->buf, nc);
		if (!nb)
			return false;
		f->buf = nb;
		f->buf_cap = nc;
	}
	piece *p = &f->pc[f->npieces++];
	p->rel = rel;
	p->off = f->total;
	p->len = (uint16_t)len;
	memcpy(f->buf + f->total, data, len);
	f->total = (uint16_t)(f->total + len);
	return true;
}

bool flow_put(flowtab *t, flow *f, uint32_t seq, const uint8_t *data, size_t len)
{
	if (f->state != FLOW_COLLECT || !len || len > FLOW_WINDOW)
		return false;
	if (!f->npieces && !f->anchored)
		f->anchor = (int32_t)seq;
	int32_t rel = (int32_t)(seq - (uint32_t)f->anchor);
	if (rel < -FLOW_BACK || rel + (int32_t)len > FLOW_WINDOW)
		return false;
	// начало потока известно по SYN, данных раньше него не бывает
	if (f->anchored && rel < 0)
		return false;
	const piece *s[FLOW_PIECES_MAX];
	int n = f->npieces;
	sort_pieces(f, s);
	int32_t hi = rel + (int32_t)len, cur = rel;
	size_t before = f->total;
	for (int i = 0; i < n; i++) {
		const piece *p = s[i];
		if (p->rel + p->len <= cur)
			continue;
		if (p->rel >= hi)
			break;
		if (p->rel > cur && !add_piece(t, f, cur, data + (cur - rel), (size_t)(p->rel - cur)))
			goto overflow;
		if (p->rel + p->len > cur)
			cur = p->rel + p->len;
	}
	if (cur < hi && !add_piece(t, f, cur, data + (cur - rel), (size_t)(hi - cur)))
		goto overflow;
	return f->total != before;
overflow:
	flow_stop(t, f, FLOW_DEAD);
	return false;
}

size_t flow_prefix(const flow *f, uint8_t *scratch, size_t cap, int32_t *start)
{
	*start = 0;
	if (!f->npieces)
		return 0;
	const piece *s[FLOW_PIECES_MAX];
	sort_pieces(f, s);
	*start = s[0]->rel;
	size_t n = 0;
	for (int i = 0; i < f->npieces; i++) {
		const piece *p = s[i];
		if (i && p->rel != s[i - 1]->rel + s[i - 1]->len)
			break;
		size_t take = p->len;
		if (n + take > cap)
			take = cap - n;
		memcpy(scratch + n, f->buf + p->off, take);
		n += take;
	}
	return n;
}

void flow_stop(flowtab *t, flow *f, int state)
{
	release(t, f);
	f->state = (uint8_t)state;
}
