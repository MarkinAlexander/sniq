#include "table.h"

#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define SAMPLE 8
#define SNAP_CHUNK 64
#define POOL_CHUNK 1024

typedef struct {
	uint64_t seq;
	uint32_t id;
} ring_slot;

struct table {
	pthread_mutex_t mu;
	pthread_cond_t cond;
	int max_names, max_entries, max_per_name, ttl_ms, refresh_ms;
	hname **names;
	uint32_t names_cap, n_names, n_name_free;
	uint32_t *name_free, *name_buckets, nb_names;
	entry **entries;
	uint32_t entries_cap, n_entries, n_entry_free;
	uint32_t *entry_free, *entry_buckets, nb_entries;
	ring_slot *ring;
	uint64_t log_seq, lru_seq;
	uint32_t epoch, rng;
};

static uint32_t name_hash(const char *s, size_t n)
{
	uint32_t h = 2166136261u;
	for (size_t i = 0; i < n; i++) {
		h ^= (uint8_t)s[i];
		h *= 16777619u;
	}
	return h;
}

static uint32_t addr_hash(const ipaddr *a)
{
	uint32_t h = a->family;
	for (int i = 0; i < 16; i += 4)
		h = hash32(h ^ ld32(a->b + i));
	return h;
}

static uint32_t rng_next(table *t)
{
	t->rng = t->rng * 1664525u + 1013904223u;
	return t->rng;
}

static void name_put(hname *n)
{
	if (!--n->refs)
		free(n);
}

static void entry_put(entry *e)
{
	if (!--e->refs) {
		name_put(e->name);
		free(e);
	}
}

static bool pool_grow(void *pool, uint32_t **freelist, uint32_t *cap, uint32_t *nfree, uint32_t max, size_t elem)
{
	void **arr = pool;
	if (*cap >= max)
		return false;
	uint32_t old = *cap, nc = old + POOL_CHUNK;
	if (nc > max)
		nc = max;
	void *na = realloc(*arr, nc * elem);
	if (!na)
		return false;
	*arr = na;
	uint32_t *nf = realloc(*freelist, nc * sizeof **freelist);
	if (!nf)
		return false;
	*freelist = nf;
	memset((char *)*arr + old * elem, 0, (nc - old) * elem);
	for (uint32_t i = old; i < nc; i++)
		(*freelist)[(*nfree)++] = i + 1;
	*cap = nc;
	return true;
}

static void name_unlink(table *t, hname *n)
{
	uint32_t *b = &t->name_buckets[n->hash & (t->nb_names - 1)];
	while (*b != n->id)
		b = &t->names[*b - 1]->next;
	*b = n->next;
	t->names[n->id - 1] = NULL;
	t->name_free[t->n_name_free++] = n->id;
	t->n_names--;
	name_put(n);
}

static void entry_unlink(table *t, entry *e)
{
	hname *n = e->name;
	uint32_t *p = &t->entry_buckets[e->bhash & (t->nb_entries - 1)];
	while (*p != e->id)
		p = &t->entries[*p - 1]->next;
	*p = e->next;
	uint32_t *q = &n->ahead;
	while (*q != e->id)
		q = &t->entries[*q - 1]->anext;
	*q = e->anext;
	t->entries[e->id - 1] = NULL;
	t->entry_free[t->n_entry_free++] = e->id;
	t->n_entries--;
	entry_put(e);
	if (!--n->addrs)
		name_unlink(t, n);
}

static bool evict_entry(table *t)
{
	entry *best = NULL;
	for (int i = 0; i < SAMPLE && t->entries_cap; i++) {
		entry *e = t->entries[rng_next(t) % t->entries_cap];
		if (e && (!best || e->lru < best->lru))
			best = e;
	}
	if (best)
		entry_unlink(t, best);
	return best != NULL;
}

static bool evict_name(table *t)
{
	hname *best = NULL;
	if (t->names_cap)
		for (int i = 0; i < SAMPLE; i++) {
			hname *n = t->names[rng_next(t) % t->names_cap];
			if (n && (!best || n->lru < best->lru))
				best = n;
		}
	if (!best)
		for (uint32_t i = 0; i < t->names_cap && !best; i++)
			best = t->names[i];
	if (!best)
		return false;
	// последний адрес уносит вместе с собой и имя
	while (best->addrs > 1)
		entry_unlink(t, t->entries[best->ahead - 1]);
	if (best->ahead)
		entry_unlink(t, t->entries[best->ahead - 1]);
	else
		name_unlink(t, best);
	return true;
}

static hname *name_get(table *t, const char *s, size_t len, bool create)
{
	uint32_t h = name_hash(s, len);
	if (t->nb_names)
		for (uint32_t id = t->name_buckets[h & (t->nb_names - 1)]; id; id = t->names[id - 1]->next) {
			hname *n = t->names[id - 1];
			if (n->hash == h && n->len == len && !memcmp(n->s, s, len))
				return n;
		}
	if (!create)
		return NULL;
	if (t->n_names >= (uint32_t)t->max_names && !evict_name(t))
		return NULL;
	if (!t->n_name_free && !pool_grow(&t->names, &t->name_free, &t->names_cap, &t->n_name_free, (uint32_t)t->max_names, sizeof *t->names))
		return NULL;
	uint32_t id = t->name_free[--t->n_name_free];
	if (!t->nb_names || t->n_names + 1 > t->nb_names) {
		uint32_t nn = t->nb_names ? t->nb_names * 2 : 256;
		uint32_t *nb = calloc(nn, sizeof *nb);
		if (!nb)
			goto back;
		for (uint32_t i = 0; i < t->names_cap; i++) {
			hname *n = t->names[i];
			if (!n)
				continue;
			uint32_t b = n->hash & (nn - 1);
			n->next = nb[b];
			nb[b] = n->id;
		}
		free(t->name_buckets);
		t->name_buckets = nb;
		t->nb_names = nn;
	}
	hname *n = malloc(sizeof *n + len + 1);
	if (!n)
		goto back;
	n->hash = h;
	n->id = id;
	n->len = (uint16_t)len;
	n->addrs = 0;
	n->ahead = 0;
	n->last_mono = 0;
	n->refs = 1;
	memcpy(n->s, s, len);
	n->s[len] = 0;
	uint32_t b = h & (t->nb_names - 1);
	n->next = t->name_buckets[b];
	t->name_buckets[b] = id;
	t->names[id - 1] = n;
	t->n_names++;
	return n;
back:
	t->name_free[t->n_name_free++] = id;
	return NULL;
}

static entry *entry_get(table *t, hname *n, const ipaddr *addr, bool *created)
{
	uint32_t bh = hash32(n->hash ^ (addr_hash(addr) * 2654435761u));
	if (t->nb_entries)
		for (uint32_t id = t->entry_buckets[bh & (t->nb_entries - 1)]; id; id = t->entries[id - 1]->next) {
			entry *e = t->entries[id - 1];
			if (e->bhash == bh && e->name == n && addr_equal(&e->addr, addr)) {
				*created = false;
				return e;
			}
		}
	*created = true;
	if (n->addrs >= t->max_per_name) {
		entry *old = NULL;
		for (uint32_t id = n->ahead; id; id = t->entries[id - 1]->anext) {
			entry *e = t->entries[id - 1];
			if (!old || e->lru < old->lru)
				old = e;
		}
		entry_unlink(t, old);
	}
	if (t->n_entries >= (uint32_t)t->max_entries && !evict_entry(t))
		return NULL;
	if (!t->n_entry_free && !pool_grow(&t->entries, &t->entry_free, &t->entries_cap, &t->n_entry_free, (uint32_t)t->max_entries, sizeof *t->entries))
		return NULL;
	uint32_t id = t->entry_free[--t->n_entry_free];
	if (!t->nb_entries || t->n_entries + 1 > t->nb_entries) {
		uint32_t nn = t->nb_entries ? t->nb_entries * 2 : 256;
		uint32_t *nb = calloc(nn, sizeof *nb);
		if (!nb)
			goto back;
		for (uint32_t i = 0; i < t->entries_cap; i++) {
			entry *e = t->entries[i];
			if (!e)
				continue;
			uint32_t b = e->bhash & (nn - 1);
			e->next = nb[b];
			nb[b] = e->id;
		}
		free(t->entry_buckets);
		t->entry_buckets = nb;
		t->nb_entries = nn;
	}
	entry *e = calloc(1, sizeof *e);
	if (!e)
		goto back;
	e->id = id;
	e->bhash = bh;
	e->name = n;
	n->refs++;
	e->addr = *addr;
	e->refs = 1;
	uint32_t b = bh & (t->nb_entries - 1);
	e->next = t->entry_buckets[b];
	t->entry_buckets[b] = id;
	e->anext = n->ahead;
	n->ahead = id;
	t->entries[id - 1] = e;
	t->n_entries++;
	n->addrs++;
	return e;
back:
	t->entry_free[t->n_entry_free++] = id;
	return NULL;
}

static int observe(table *t, const char *nm, size_t len, const ipaddr *addr, int proto, int origin, uint32_t hits, time_t first_wall, time_t last_wall, uint64_t age_ms)
{
	if (!len || len > NAME_MAX_LEN)
		return 0;
	int logged = 0;
	uint64_t now = now_ms();
	pthread_mutex_lock(&t->mu);
	hname *n = name_get(t, nm, len, true);
	if (n) {
		bool created;
		entry *e = entry_get(t, n, addr, &created);
		if (e) {
			e->hits += hits;
			e->last_wall = last_wall;
			e->last_mono = now - age_ms;
			// отдельный счётчик вместо времени: за одну миллисекунду приходят десятки имён
			e->lru = ++t->lru_seq;
			if (created) {
				e->first_wall = first_wall;
				e->proto = (uint8_t)proto;
				e->origin = (uint8_t)origin;
				logged = 1;
			} else {
				if (!(e->proto & proto) || !(e->origin & origin))
					logged = 1;
				e->proto |= (uint8_t)proto;
				e->origin |= (uint8_t)origin;
				if (now - e->logged_mono >= (uint64_t)t->refresh_ms)
					logged = 1;
			}
			if (logged) {
				e->logged_mono = now;
				e->seq = ++t->log_seq;
				t->ring[t->log_seq % TABLE_RING] = (ring_slot){ t->log_seq, e->id };
				pthread_cond_broadcast(&t->cond);
			}
			if (e->last_mono > n->last_mono)
				n->last_mono = e->last_mono;
			n->lru = e->lru;
		} else if (!n->addrs)
			name_unlink(t, n);
	}
	pthread_mutex_unlock(&t->mu);
	return logged;
}

int table_observe(table *t, const char *name, size_t len, const ipaddr *addr, int proto, int origin)
{
	time_t now = now_wall();
	return observe(t, name, len, addr, proto, origin, 1, now, now, 0);
}

void table_observe_restored(table *t, const char *name, size_t len, const ipaddr *addr, int proto, int origin, uint32_t hits, time_t first_wall, time_t last_wall, uint64_t age_ms)
{
	observe(t, name, len, addr, proto, origin, hits, first_wall, last_wall, age_ms);
}

table *table_create(const config *c, char *err, size_t errcap)
{
	table *t = calloc(1, sizeof *t);
	if (!t || pthread_mutex_init(&t->mu, NULL) || pthread_cond_init(&t->cond, NULL)) {
		snprintf(err, errcap, "out of memory");
		free(t);
		return NULL;
	}
	t->ring = calloc(TABLE_RING, sizeof *t->ring);
	if (!t->ring) {
		snprintf(err, errcap, "out of memory");
		free(t);
		return NULL;
	}
	t->rng = (uint32_t)now_ms() | 1;
	table_set_limits(t, c);
	return t;
}

void table_set_limits(table *t, const config *c)
{
	t->max_names = c->max_names;
	t->max_entries = c->max_entries;
	t->max_per_name = c->max_addr_per_name;
	t->ttl_ms = c->ttl * 1000;
	t->refresh_ms = c->refresh * 1000;
}

void table_destroy(table *t)
{
	if (!t)
		return;
	table_clear(t);
	free(t->names);
	free(t->name_free);
	free(t->name_buckets);
	free(t->entries);
	free(t->entry_free);
	free(t->entry_buckets);
	free(t->ring);
	pthread_mutex_destroy(&t->mu);
	pthread_cond_destroy(&t->cond);
	free(t);
}

void table_clear(table *t)
{
	pthread_mutex_lock(&t->mu);
	for (uint32_t i = 0; i < t->entries_cap; i++)
		if (t->entries[i])
			entry_unlink(t, t->entries[i]);
	t->epoch++;
	pthread_cond_broadcast(&t->cond);
	pthread_mutex_unlock(&t->mu);
}

void table_expire(table *t)
{
	uint64_t now = now_ms();
	pthread_mutex_lock(&t->mu);
	for (uint32_t i = 0; i < t->entries_cap; i++) {
		entry *e = t->entries[i];
		if (e && now - e->last_mono >= (uint64_t)t->ttl_ms)
			entry_unlink(t, e);
	}
	pthread_mutex_unlock(&t->mu);
}

static bool snap_add(tsnap *s, entry *e)
{
	if (s->n == s->cap) {
		size_t nc = s->cap ? s->cap * 2 : SNAP_CHUNK;
		entry **nv = realloc(s->v, nc * sizeof *nv);
		if (!nv) {
			s->oom = true;
			return false;
		}
		s->v = nv;
		s->cap = nc;
	}
	e->refs++;
	s->v[s->n++] = e;
	return true;
}

static bool match(const entry *e, const tfilter *f)
{
	if (f->proto && !(e->proto & f->proto))
		return false;
	if (f->family && e->addr.family != f->family)
		return false;
	if (f->suffix && *f->suffix) {
		size_t nl = e->name->len, sl = strlen(f->suffix);
		if (nl < sl || memcmp(e->name->s + nl - sl, f->suffix, sl))
			return false;
	}
	// имена канонически в нижнем регистре, подстрока ищется по всему имени
	if (f->any && *f->any && !strstr(e->name->s, f->any))
		return false;
	return true;
}

bool table_query(table *t, tsnap *s, const char *q, size_t qlen, const tfilter *f)
{
	memset(s, 0, sizeof *s);
	s->t = t;
	pthread_mutex_lock(&t->mu);
	for (uint32_t i = 0; i < t->entries_cap && !s->oom; i++) {
		entry *e = t->entries[i];
		if (!e || !match(e, f))
			continue;
		size_t nl = e->name->len;
		bool hit = nl == qlen && !memcmp(e->name->s, q, qlen);
		if (!hit && f->subdomains && nl > qlen + 1)
			hit = e->name->s[nl - qlen - 1] == '.' && !memcmp(e->name->s + nl - qlen, q, qlen);
		if (!hit && f->any && *f->any)
			hit = true;
		if (hit)
			snap_add(s, e);
	}
	pthread_mutex_unlock(&t->mu);
	return !s->oom;
}

bool table_reverse(table *t, tsnap *s, const ipaddr *addr, const tfilter *f)
{
	memset(s, 0, sizeof *s);
	s->t = t;
	pthread_mutex_lock(&t->mu);
	for (uint32_t i = 0; i < t->entries_cap && !s->oom; i++) {
		entry *e = t->entries[i];
		if (e && addr_equal(&e->addr, addr) && match(e, f))
			snap_add(s, e);
	}
	pthread_mutex_unlock(&t->mu);
	return !s->oom;
}

bool table_since(table *t, tsnap *s, const tfilter *f, uint64_t since, uint32_t epoch, bool *full, uint64_t *seq, uint32_t *epoch_out)
{
	memset(s, 0, sizeof *s);
	s->t = t;
	pthread_mutex_lock(&t->mu);
	bool all = !since || epoch != t->epoch || t->log_seq - since >= TABLE_RING;
	if (all) {
		for (uint32_t i = 0; i < t->entries_cap && !s->oom; i++)
			if (t->entries[i] && match(t->entries[i], f))
				snap_add(s, t->entries[i]);
	} else {
		for (uint64_t q = since + 1; q <= t->log_seq && !s->oom; q++) {
			ring_slot *r = &t->ring[q % TABLE_RING];
			if (r->seq != q || r->id > t->entries_cap)
				continue;
			entry *e = t->entries[r->id - 1];
			if (e && e->seq == q && match(e, f))
				snap_add(s, e);
		}
	}
	*full = all;
	*seq = t->log_seq;
	*epoch_out = t->epoch;
	pthread_mutex_unlock(&t->mu);
	return !s->oom;
}

void table_snap_free(tsnap *s)
{
	if (!s->t)
		return;
	pthread_mutex_lock(&s->t->mu);
	for (size_t i = 0; i < s->n; i++)
		entry_put(s->v[i]);
	pthread_mutex_unlock(&s->t->mu);
	free(s->v);
	memset(s, 0, sizeof *s);
}

bool table_wait(table *t, uint64_t seq, uint32_t epoch, int timeout_ms)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_nsec += (long)timeout_ms * 1000000L;
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000L;
	}
	pthread_mutex_lock(&t->mu);
	while (t->log_seq == seq && t->epoch == epoch)
		if (pthread_cond_timedwait(&t->cond, &t->mu, &ts) == ETIMEDOUT)
			break;
	bool changed = t->log_seq != seq || t->epoch != epoch;
	pthread_mutex_unlock(&t->mu);
	return changed;
}

bool table_save(table *t, const char *path, char *err, size_t errcap)
{
	jout o;
	jo_init(&o);
	uint64_t now = now_ms();
	char line[NAME_MAX_LEN + 200];
	pthread_mutex_lock(&t->mu);
	for (uint32_t i = 0; i < t->entries_cap && jo_ok(&o); i++) {
		entry *e = t->entries[i];
		if (!e)
			continue;
		char cidr[ADDR_STR_LEN];
		addr_format_cidr(&e->addr, cidr, sizeof cidr);
		int n = snprintf(line, sizeof line, "%s\t%s\t%lld\t%lld\t%llu\t%u\t%u\t%u\n", entry_name(e), cidr, (long long)e->first_wall, (long long)e->last_wall,
			(unsigned long long)((now - e->last_mono) / 1000), e->proto, e->origin, e->hits);
		if (n > 0)
			jo_raw(&o, line, (size_t)n);
	}
	pthread_mutex_unlock(&t->mu);
	bool ok = jo_ok(&o) && write_file_atomic(path, o.buf ? o.buf : "", o.len);
	if (!ok)
		snprintf(err, errcap, "cannot write %s", path);
	jo_free(&o);
	return ok;
}

bool table_load(table *t, const char *path, char *err, size_t errcap)
{
	size_t len;
	char *data = read_file(path, &len);
	if (!data) {
		snprintf(err, errcap, "cannot read %s", path);
		return false;
	}
	unsigned loaded = 0;
	char *save = NULL;
	for (char *ln = strtok_r(data, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
		char *f[8], *sp = NULL;
		int nf = 0;
		for (char *tok = strtok_r(ln, "\t", &sp); tok && nf < 8; tok = strtok_r(NULL, "\t", &sp))
			f[nf++] = tok;
		if (nf != 8)
			continue;
		// снапшот мог быть писан руками: имя приводим к каноническому виду
		for (char *p = f[0]; *p; p++)
			*p = (char)tolower((unsigned char)*p);
		char *slash = strchr(f[1], '/');
		if (slash)
			*slash = 0;
		ipaddr addr;
		uint32_t age, proto, origin, hits;
		if (!addr_parse(&addr, f[1]) || !parse_u32(f[4], &age) || !parse_u32(f[5], &proto) || !parse_u32(f[6], &origin) || !parse_u32(f[7], &hits))
			continue;
		if ((uint64_t)age * 1000 >= (uint64_t)t->ttl_ms)
			continue;
		table_observe_restored(t, f[0], strlen(f[0]), &addr, (int)(proto & 7), (int)(origin & 3), hits, (time_t)strtoll(f[2], NULL, 10), (time_t)strtoll(f[3], NULL, 10), (uint64_t)age * 1000);
		loaded++;
	}
	free(data);
	if (err && errcap)
		snprintf(err, errcap, "%u entries", loaded);
	return true;
}

void table_stats(table *t, uint64_t *names, uint64_t *entries, uint64_t *hits, uint64_t *seq, uint32_t *epoch, size_t *mem)
{
	pthread_mutex_lock(&t->mu);
	uint64_t h = 0, name_bytes = 0;
	for (uint32_t i = 0; i < t->names_cap; i++)
		if (t->names[i])
			name_bytes += sizeof(hname) + t->names[i]->len + 1;
	for (uint32_t i = 0; i < t->entries_cap; i++)
		if (t->entries[i])
			h += t->entries[i]->hits;
	*names = t->n_names;
	*entries = t->n_entries;
	*hits = h;
	*seq = t->log_seq;
	*epoch = t->epoch;
	*mem = name_bytes + t->n_entries * sizeof(entry) + t->names_cap * (sizeof(void *) + 4) + t->entries_cap * (sizeof(void *) + 4) + (t->nb_names + t->nb_entries) * 4 + TABLE_RING * sizeof(ring_slot);
	pthread_mutex_unlock(&t->mu);
}
