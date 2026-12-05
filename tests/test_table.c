#include "table.h"
#include "test.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const ipaddr *ip(const char *s)
{
	static ipaddr a;
	CHECK(addr_parse(&a, s));
	return &a;
}

static table *make(int names, int per_name, int ttl, int refresh)
{
	config c;
	char err[128] = "";
	config_default(&c);
	c.max_names = names;
	c.max_entries = names * per_name + 4;
	c.max_addr_per_name = per_name;
	c.ttl = ttl;
	c.refresh = refresh;
	table *t = table_create(&c, err, sizeof err);
	CHECK(t && !*err);
	return t;
}

static size_t count(table *t, const char *name, int sub)
{
	tsnap s;
	tfilter f = { .subdomains = sub != 0 };
	CHECK(table_query(t, &s, name, strlen(name), &f));
	size_t n = s.n;
	table_snap_free(&s);
	return n;
}

static bool has(table *t, const char *name, const char *addr, int *proto, int *origin, uint32_t *hits)
{
	tsnap s;
	tfilter f = { 0 };
	bool found = false;
	CHECK(table_query(t, &s, name, strlen(name), &f));
	for (size_t i = 0; i < s.n; i++) {
		char text[ADDR_STR_LEN];
		addr_format(&s.v[i]->addr, text, sizeof text);
		if (!strcmp(text, addr)) {
			found = true;
			if (proto)
				*proto = s.v[i]->proto;
			if (origin)
				*origin = s.v[i]->origin;
			if (hits)
				*hits = s.v[i]->hits;
		}
	}
	table_snap_free(&s);
	return found;
}

static void observe(table *t, const char *name, const char *addr, int proto, int origin)
{
	char a[ADDR_STR_LEN];
	ipaddr x = *ip(addr);
	addr_format_cidr(&x, a, sizeof a);
	table_observe(t, name, strlen(name), &x, proto, origin);
}

static void *hammer(void *arg)
{
	table *t = arg;
	for (int i = 0; i < 20000; i++)
		observe(t, "hammer.example", i & 1 ? "192.0.2.6" : "192.0.2.7", PROTO_TLS, ORIGIN_LAN);
	return NULL;
}

int main(void)
{
	char err[128] = "";
	int proto = 0, origin = 0;
	uint32_t hits = 0;
	tsnap s;
	tfilter f = { 0 };
	ipaddr a1 = *ip("192.0.2.1");
	table *t = make(8, 2, 10, 1);
	CHECK(table_observe(t, "a.example", 9, &a1, PROTO_TLS, ORIGIN_LAN) == 1);
	CHECK(table_observe(t, "a.example", 9, &a1, PROTO_TLS, ORIGIN_LAN) == 0);
	for (int i = 0; i < 100; i++)
		CHECK(table_observe(t, "a.example", 9, &a1, PROTO_TLS, ORIGIN_LAN) == 0);
	CHECK(count(t, "a.example", 0) == 1 && count(t, "a.exampl", 0) == 0 && count(t, "xa.example", 0) == 0);
	CHECK(has(t, "a.example", "192.0.2.1", &proto, &origin, &hits) && proto == PROTO_TLS && origin == ORIGIN_LAN && hits == 102);
	CHECK(table_observe(t, "a.example", 9, &a1, PROTO_QUIC, ORIGIN_LAN) == 1);
	CHECK(table_observe(t, "a.example", 9, &a1, PROTO_QUIC, ORIGIN_ROUTER) == 1);
	CHECK(has(t, "a.example", "192.0.2.1", &proto, &origin, &hits) && proto == 3 && origin == 3 && hits == 104);
	CHECK(table_observe(t, "a.example", 9, &a1, PROTO_QUIC, ORIGIN_BOTH) == 0);
	usleep(1100000);
	CHECK(table_observe(t, "a.example", 9, &a1, PROTO_QUIC, ORIGIN_BOTH) == 1);
	observe(t, "a.example", "192.0.2.2", PROTO_TLS, ORIGIN_LAN);
	observe(t, "a.example", "192.0.2.3", PROTO_TLS, ORIGIN_LAN);
	CHECK(count(t, "a.example", 0) == 2);
	CHECK(has(t, "a.example", "192.0.2.3", NULL, NULL, NULL));
	CHECK((has(t, "a.example", "192.0.2.2", NULL, NULL, NULL) != 0) + (has(t, "a.example", "192.0.2.1", NULL, NULL, NULL) != 0) == 1);
	for (int i = 0; i < 20; i++) {
		char name[32];
		snprintf(name, sizeof name, "n%d.example", i);
		observe(t, name, "198.51.100.1", PROTO_HTTP, ORIGIN_LAN);
	}
	uint64_t names, entries, hits_all, seq;
	uint32_t epoch;
	size_t mem;
	table_stats(t, &names, &entries, &hits_all, &seq, &epoch, &mem);
	CHECK(names == 8 && entries >= 8 && entries <= 20 && mem > 0 && hits_all > 0);
	CHECK(has(t, "n19.example", "198.51.100.1", &proto, &origin, &hits) && proto == PROTO_HTTP && hits == 1);
	observe(t, "cdn.www.example.org", "203.0.113.1", PROTO_QUIC, ORIGIN_ROUTER);
	observe(t, "example.org", "203.0.113.2", PROTO_QUIC, ORIGIN_ROUTER);
	observe(t, "notexample.org", "203.0.113.3", PROTO_QUIC, ORIGIN_ROUTER);
	CHECK(count(t, "example.org", 0) == 1 && count(t, "example.org", 1) == 2 && count(t, "example.org", 0) == 1);
	f.subdomains = true;
	CHECK(table_reverse(t, &s, ip("203.0.113.2"), &f) && s.n == 1 && !strcmp(entry_name(s.v[0]), "example.org"));
	table_snap_free(&s);
	CHECK(table_reverse(t, &s, ip("203.0.113.9"), &f) && s.n == 0);
	table_snap_free(&s);
	bool full;
	uint64_t next, last = 0;
	uint32_t ep;
	table_stats(t, &names, &entries, &hits_all, &seq, &epoch, &mem);
	CHECK(table_since(t, &s, &f, 0, 0, &full, &next, &ep));
	CHECK(full && s.n == entries && next == seq && ep == epoch);
	for (size_t i = 0; i < s.n; i++)
		if (s.v[i]->seq > last)
			last = s.v[i]->seq;
	table_snap_free(&s);
	CHECK(table_since(t, &s, &f, last, epoch, &full, &next, &ep) && !full && s.n == 0 && next == seq);
	table_snap_free(&s);
	observe(t, "n19.example", "198.51.100.2", PROTO_TLS, ORIGIN_LAN);
	CHECK(table_since(t, &s, &f, last, epoch, &full, &next, &ep) && !full && s.n == 1 && !strcmp(entry_name(s.v[0]), "n19.example"));
	table_snap_free(&s);
	f.proto = PROTO_QUIC;
	int kept = has(t, "a.example", "192.0.2.3", NULL, NULL, NULL) ? 1 : 0;
	CHECK(table_since(t, &s, &f, 0, epoch, &full, &next, &ep) && s.n == 3 + (size_t)kept);
	table_snap_free(&s);
	f.proto = 0;
	f.family = 6;
	CHECK(table_since(t, &s, &f, 0, epoch, &full, &next, &ep) && s.n == 0);
	table_snap_free(&s);
	f.family = 0;
	f.suffix = ".org";
	CHECK(table_query(t, &s, "example.org", strlen("example.org"), &f) && s.n == 2);
	table_snap_free(&s);
	f.suffix = NULL;
	// подстрока в любой части имени сама отбирает
	f.any = "example.org";
	CHECK(table_query(t, &s, "", strlen(""), &f) && s.n == 3);
	table_snap_free(&s);
	f.any = "EXAMPLE.ORG";
	CHECK(table_query(t, &s, "", strlen(""), &f) && s.n == 0);
	table_snap_free(&s);
	f.any = "";
	CHECK(table_query(t, &s, "", strlen(""), &f) && s.n == 0);
	table_snap_free(&s);
	f.any = NULL;
	f.suffix = "";
	table_stats(t, &names, &entries, &hits_all, &seq, &epoch, &mem);
	CHECK(table_wait(t, seq, epoch, 50) == false);
	table_clear(t);
	CHECK(count(t, "a.example", 0) == 0 && count(t, "n19.example", 0) == 0);
	CHECK(table_since(t, &s, &f, last, epoch, &full, &next, &ep) && full && s.n == 0 && ep == epoch + 1);
	table_snap_free(&s);
	CHECK(table_wait(t, seq, epoch, 50));
	pthread_t th;
	CHECK(pthread_create(&th, NULL, hammer, t) == 0);
	size_t biggest = 0;
	for (int i = 0; i < 2000; i++) {
		size_t n = count(t, "hammer.example", 0);
		if (n > biggest)
			biggest = n;
	}
	pthread_join(th, NULL);
	CHECK(count(t, "hammer.example", 0) == 2 && has(t, "hammer.example", "192.0.2.6", &proto, &origin, &hits) && hits == 10000);
	CHECK(biggest == 2);
	tsnap hold;
	CHECK(table_query(t, &hold, "hammer.example", strlen("hammer.example"), &f));
	table_clear(t);
	observe(t, "hammer.example", "192.0.2.6", PROTO_TLS, ORIGIN_LAN);
	CHECK(hold.n == 2 && !strcmp(entry_name(hold.v[0]), "hammer.example") && !strcmp(entry_name(hold.v[1]), "hammer.example"));
	table_snap_free(&hold);
	table_destroy(t);
	table *u = make(4, 2, 1, 1);
	observe(u, "ttl.example", "192.0.2.4", PROTO_TLS, ORIGIN_LAN);
	table_expire(u);
	CHECK(count(u, "ttl.example", 0) == 1);
	usleep(1100000);
	table_expire(u);
	CHECK(count(u, "ttl.example", 0) == 0);
	table_destroy(u);
	table *v = make(8, 2, 600, 300), *w;
	observe(v, "save.example", "2001:db8::5", PROTO_TLS, ORIGIN_LAN);
	observe(v, "save.example", "2001:db8::5", PROTO_QUIC, ORIGIN_ROUTER);
	observe(v, "save.example", "2001:db8::5", PROTO_QUIC, ORIGIN_ROUTER);
	observe(v, "load.example", "192.0.2.9", PROTO_HTTP, ORIGIN_LAN);
	char path[] = "/tmp/sniq-table-test-XXXXXX";
	int fd = mkstemp(path);
	CHECK(fd >= 0);
	close(fd);
	CHECK(table_save(v, path, err, sizeof err));
	CHECK(!table_save(v, "/nonexistent/dir/state", err, sizeof err) && *err);
	w = make(8, 2, 600, 300);
	CHECK(!table_load(w, "/nonexistent/state", err, sizeof err) && *err);
	err[0] = 0;
	CHECK(table_load(w, path, err, sizeof err) && !strcmp(err, "2 entries"));
	CHECK(count(w, "save.example", 0) == 1 && count(w, "load.example", 0) == 1 && count(w, "nothing", 0) == 0);
	CHECK(has(w, "save.example", "2001:db8::5", &proto, &origin, &hits) && proto == 3 && origin == 3 && hits == 3);
	CHECK(has(w, "load.example", "192.0.2.9", &proto, &origin, &hits) && proto == PROTO_HTTP && hits == 1);
	CHECK(has(w, "save.example", "192.0.2.9", NULL, NULL, NULL) == false);
	unlink(path);
	table_destroy(v);
	table_destroy(w);
	table *r = make(8, 2, 600, 0);
	for (int i = 0; i < 5000; i++)
		observe(r, i & 1 ? "r1.example" : "r2.example", "192.0.2.8", i & 2 ? PROTO_TLS : PROTO_QUIC, ORIGIN_LAN);
	table_stats(r, &names, &entries, &hits_all, &seq, &epoch, &mem);
	CHECK(seq == 5000 && entries == 2);
	CHECK(table_since(r, &s, &f, 1, epoch, &full, &next, &ep) && full);
	table_snap_free(&s);
	CHECK(table_since(r, &s, &f, 4998, epoch, &full, &next, &ep) && !full && s.n == 2 && next == 5000);
	table_snap_free(&s);
	CHECK(table_since(r, &s, &f, 5000, epoch, &full, &next, &ep) && !full && s.n == 0);
	table_snap_free(&s);
	table_destroy(r);
	table_destroy(NULL);
	t = make(8, 2, 600, 300);
	CHECK(!table_observe(t, "x", NAME_MAX_LEN + 1, &a1, PROTO_TLS, ORIGIN_LAN) && count(t, "x", 0) == 0);
	CHECK(table_observe(t, "", 0, &a1, PROTO_TLS, ORIGIN_LAN) == 0);
	CHECK(table_observe(t, "bad", 3, &a1, 0, ORIGIN_LAN) == 1 && count(t, "bad", 0) == 1);
	table_destroy(t);
	return 0;
}
