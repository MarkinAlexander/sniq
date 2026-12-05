#ifndef SNIQ_TABLE_H
#define SNIQ_TABLE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "addr.h"
#include "config.h"

#define NAME_MAX_LEN 255
#define TABLE_RING 4096

typedef struct hname {
	uint32_t hash, next, ahead, id, refs;
	uint16_t len, addrs;
	uint64_t last_mono, lru;
	char s[];
} hname;

typedef struct entry {
	hname *name;
	ipaddr addr;
	time_t first_wall, last_wall;
	uint64_t last_mono, logged_mono, seq, lru;
	uint32_t next, anext, id, bhash, hits;
	uint16_t refs;
	uint8_t proto, origin;
} entry;

typedef struct table table;

typedef struct {
	table *t;
	entry **v;
	size_t n, cap;
	bool oom;
} tsnap;

typedef struct {
	bool subdomains;
	int proto;
	int family;
	const char *suffix;
	const char *any;
} tfilter;

table *table_create(const config *c, char *err, size_t errcap);
void table_destroy(table *t);
void table_set_limits(table *t, const config *c);
int table_observe(table *t, const char *name, size_t len, const ipaddr *addr, int proto, int origin);
void table_observe_restored(table *t, const char *name, size_t len, const ipaddr *addr, int proto, int origin, uint32_t hits, time_t first_wall, time_t last_wall, uint64_t age_ms);
void table_clear(table *t);
void table_expire(table *t);
bool table_query(table *t, tsnap *s, const char *q, size_t qlen, const tfilter *f);
bool table_reverse(table *t, tsnap *s, const ipaddr *addr, const tfilter *f);
bool table_since(table *t, tsnap *s, const tfilter *f, uint64_t since, uint32_t epoch, bool *full, uint64_t *seq, uint32_t *epoch_out);
void table_snap_free(tsnap *s);
bool table_wait(table *t, uint64_t seq, uint32_t epoch, int timeout_ms);
bool table_save(table *t, const char *path, char *err, size_t errcap);
bool table_load(table *t, const char *path, char *err, size_t errcap);
void table_stats(table *t, uint64_t *names, uint64_t *entries, uint64_t *hits, uint64_t *seq, uint32_t *epoch, size_t *mem);

static inline const char *entry_name(const entry *e)
{
	return e->name->s;
}

#endif
