#include "flow.h"
#include "test.h"

#include <string.h>

static flowkey *key(uint16_t sport)
{
	static flowkey k;
	memset(&k, 0, sizeof k);
	k.family = 4;
	k.sport = sport;
	k.dport = 443;
	addr_from_bytes(&k.src, AF_INET, (const uint8_t *)"\xc0\x00\x02\x01");
	addr_from_bytes(&k.dst, AF_INET, (const uint8_t *)"\xc0\x00\x02\x10");
	return &k;
}

static int32_t start_at;

static size_t prefix(flow *f, char *out)
{
	uint8_t scratch[FLOW_WINDOW];
	size_t n = flow_prefix(f, scratch, sizeof scratch, &start_at);
	memcpy(out, scratch, n);
	out[n] = 0;
	return n;
}

static bool put(flowtab *t, flow *f, uint32_t seq, const char *s)
{
	return flow_put(t, f, seq, (const uint8_t *)s, strlen(s));
}

static int live(flowtab *t)
{
	int n = 0;
	for (int i = 0; i < t->max; i++)
		n += t->slots[i].state != FLOW_FREE;
	return n;
}

int main(void)
{
	char text[FLOW_WINDOW + 1];
	uint8_t *big = malloc(FLOW_WINDOW);
	static const uint8_t one[1] = { 'x' };
	CHECK(big);
	memset(big, 'A', FLOW_WINDOW);
	flowtab t;
	CHECK(flowtab_init(&t, 8, 15000, 8));
	CHECK(flowtab_mem(&t) > 0);
	CHECK(flowtab_get(&t, key(1), 1000, false) == NULL);
	flow *f = flowtab_get(&t, key(1), 1000, true);
	CHECK(f && f->state == FLOW_COLLECT);
	CHECK(put(&t, f, 1000, "hello ") && prefix(f, text) == 6 && !strcmp(text, "hello "));
	CHECK(!put(&t, f, 1000, "hello "));
	CHECK(!put(&t, f, 1002, "llo "));
	CHECK(put(&t, f, 1003, "lo world") && prefix(f, text) == 11 && !strcmp(text, "hello world"));
	CHECK(!put(&t, f, 1003, "lo world") && f->state == FLOW_COLLECT);
	f = flowtab_get(&t, key(2), 1000, true);
	CHECK(put(&t, f, 1006, "world") && prefix(f, text) == 5 && start_at == 0);
	CHECK(put(&t, f, 1000, "hello ") && prefix(f, text) == 11 && start_at == -6 && !strcmp(text, "hello world"));
	f = flowtab_get(&t, key(3), 1000, true);
	CHECK(put(&t, f, 1000, "AB") && put(&t, f, 1006, "GH") && prefix(f, text) == 2 && start_at == 0 && !strcmp(text, "AB"));
	CHECK(put(&t, f, 1002, "CDEF") && prefix(f, text) == 8 && start_at == 0 && !strcmp(text, "ABCDEFGH"));
	CHECK(!put(&t, f, 1003, "XYZ") && prefix(f, text) == 8 && !strcmp(text, "ABCDEFGH"));
	f = flowtab_get(&t, key(4), 1000, true);
	CHECK(put(&t, f, 1005, "world") && prefix(f, text) == 5 && start_at == 0);
	CHECK(put(&t, f, 1000, "hello ") && prefix(f, text) == 10 && start_at == -5 && !strcmp(text, "helloworld"));
	CHECK(!put(&t, f, 1005u - (uint32_t)(FLOW_BACK + 1), "x") && f->state == FLOW_COLLECT);
	CHECK(!put(&t, f, 1005 + FLOW_WINDOW, "x"));
	CHECK(flowtab_get(&t, key(4), 1000, true) == f);
	f = flowtab_get(&t, key(5), 1000, true);
	for (int i = 0; i < FLOW_PIECES_MAX; i++)
		CHECK(put(&t, f, (uint32_t)(1000 + i * 10), "x"));
	CHECK(!put(&t, f, 5000, "x") && f->state == FLOW_DEAD);
	CHECK(!put(&t, f, 6000, "x"));
	f = flowtab_get(&t, key(6), 1000, true);
	CHECK(flow_put(&t, f, 1000, big, FLOW_WINDOW) && prefix(f, text) == FLOW_WINDOW);
	CHECK(!flow_put(&t, f, 1000, big, FLOW_WINDOW) && !flow_put(&t, f, 1000 + FLOW_WINDOW, one, 1) && f->state == FLOW_COLLECT);
	f = flowtab_get(&t, key(7), 1000, true);
	CHECK(flow_put(&t, f, 1000, big, 16000) && prefix(f, text) == 16000);
	CHECK(flow_put(&t, f, 17000, big, 384) && prefix(f, text) == 16384);
	CHECK(!flow_put(&t, f, (uint32_t)(1000 - 8000), big, 385) && f->state == FLOW_DEAD);
	CHECK(live(&t) == 7);
	flowtab_expire(&t, 1000 + 15000 - 1);
	CHECK(live(&t) == 7);
	flowtab_expire(&t, 1000 + 15000);
	CHECK(live(&t) == 0);
	f = flowtab_get(&t, key(1), 17000, true);
	CHECK(f && f->state == FLOW_COLLECT && f->npieces == 0 && !f->buf);
	flow_stop(&t, f, FLOW_DONE);
	CHECK(!put(&t, f, 1000, "x") && f->state == FLOW_DONE && !f->buf);
	CHECK(flowtab_get(&t, key(1), 17001, true) == f && f->state == FLOW_DONE);
	flow_stop(&t, f, FLOW_DEAD);
	CHECK(f->state == FLOW_DEAD);
	flowtab_close(&t);
	memset(&t, 0, sizeof t);
	CHECK(flowtab_init(&t, 4, 15000, 1));
	for (int i = 0; i < 4; i++)
		CHECK(flowtab_get(&t, key((uint16_t)(100 + i)), 1000 + i, true));
	CHECK(live(&t) == 4);
	f = flowtab_get(&t, key(100), 2000, true);
	CHECK(f && flow_put(&t, f, 1000, big, 100));
	f = flowtab_get(&t, key(200), 4000, true);
	CHECK(f && !flow_put(&t, f, 1000, big, 100) && f->state == FLOW_DEAD);
	CHECK(live(&t) == 4);
	flowtab_close(&t);
	flowtab_close(&t);
	flowtab_close(&t);
	CHECK(flowtab_init(&t, 8, 15000, 2));
	f = flowtab_get(&t, key(9), 1000, true);
	f->anchor = 1000;
	f->anchored = 1;
	CHECK(!put(&t, f, 999, "x") && !put(&t, f, 900, "x") && !f->npieces);
	CHECK(put(&t, f, 1000, "ab") && put(&t, f, 1040, "cd") && prefix(f, text) == 2 && start_at == 0);
	CHECK(!put(&t, f, 990, "z"));
	CHECK(put(&t, f, 1002, "z") && prefix(f, text) == 3 && start_at == 0 && !strcmp(text, "abz"));
	flowtab_close(&t);
	CHECK(!flowtab_init(&t, 0, 15000, 1));
	CHECK(!flowtab_init(&t, -1, 15000, 1));
	free(big);
	return 0;
}
