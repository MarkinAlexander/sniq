#include "api_priv.h"

#include "util.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#define EVENT_PERIOD_MS 1000

static void lower(char *s)
{
	for (; *s; s++)
		*s = (char)tolower((unsigned char)*s);
}

static int parse_proto(const char *s)
{
	int mask = 0;
	for (const char *p = s; *p;) {
		const char *c = strchr(p, ',');
		size_t n = c ? (size_t)(c - p) : strlen(p);
		if (n == 3 && !strncasecmp(p, "tls", 3))
			mask |= PROTO_TLS;
		else if (n == 4 && !strncasecmp(p, "quic", 4))
			mask |= PROTO_QUIC;
		else if (n == 4 && !strncasecmp(p, "http", 4))
			mask |= PROTO_HTTP;
		if (!c)
			break;
		p = c + 1;
	}
	return mask;
}

static void put_proto(jout *o, int proto)
{
	static const char *names[] = { "tls", "quic", "http" };
	bool first = true;
	jo_c(o, '[');
	for (int i = 0; i < 3; i++)
		if (proto & (1 << i)) {
			if (!first)
				jo_c(o, ',');
			first = false;
			jo_lit(o, "\"");
			jo_lit(o, names[i]);
			jo_lit(o, "\"");
		}
	jo_c(o, ']');
}

static const char *origin_name(int origin)
{
	return origin == ORIGIN_LAN ? "lan" : origin == ORIGIN_ROUTER ? "router" : "both";
}

static void put_addr(jout *o, const entry *e)
{
	char a[ADDR_STR_LEN], cidr[ADDR_STR_LEN];
	addr_format(&e->addr, a, sizeof a);
	addr_format_cidr(&e->addr, cidr, sizeof cidr);
	jo_lit(o, "\"ip\":");
	jo_str(o, a, strlen(a));
	jo_lit(o, ",\"cidr\":");
	jo_str(o, cidr, strlen(cidr));
	jo_lit(o, ",\"family\":");
	jo_int(o, e->addr.family);
	jo_lit(o, ",\"proto\":");
	put_proto(o, e->proto);
	jo_lit(o, ",\"origin\":");
	jo_str(o, origin_name(e->origin), strlen(origin_name(e->origin)));
	jo_lit(o, ",\"first_seen\":");
	jo_int(o, (long long)e->first_wall);
	jo_lit(o, ",\"last_seen\":");
	jo_int(o, (long long)e->last_wall);
	jo_lit(o, ",\"hits\":");
	jo_int(o, e->hits);
	jo_lit(o, ",\"seq\":");
	jo_int(o, (long long)e->seq);
	jo_c(o, '}');
}

enum { SORT_NONE, SORT_NAME, SORT_ADDR };

static int cmp_entry(const void *a, const void *b)
{
	return strcmp(entry_name(*(entry *const *)a), entry_name(*(entry *const *)b));
}

static int cmp_addr(const void *a, const void *b)
{
	return addr_cmp(&(*(entry *const *)a)->addr, &(*(entry *const *)b)->addr);
}

static void fill_filter(const char *query, tfilter *f, char *suffix, size_t scap, char *anybuf, size_t acap)
{
	char v[16];
	memset(f, 0, sizeof *f);
	f->suffix = suffix;
	f->any = anybuf;
	*suffix = 0;
	*anybuf = 0;
	if (api_qget(query, "proto", v, sizeof v))
		f->proto = parse_proto(v);
	if (api_qget(query, "family", v, sizeof v))
		f->family = !strcmp(v, "4") ? 4 : !strcmp(v, "6") ? 6 : 0;
	if (api_qget(query, "name", suffix, scap))
		lower(suffix);
	// подстрока в любой части имени: регулярки движок не тянет, это осознанный потолок
	if (api_qget(query, "any", anybuf, acap))
		lower(anybuf);
}

static bool select_names(api *a, int fd, const char *query, int sort, tsnap *s, char *name, size_t cap, bool *sub)
{
	char v[16], suffix[HOST_MAX_LEN + 1], anybuf[HOST_MAX_LEN + 1];
	tfilter f;
	*sub = false;
	*name = 0;
	if (api_qget(query, "name", name, cap) && *name)
		lower(name);
	fill_filter(query, &f, suffix, sizeof suffix, anybuf, sizeof anybuf);
	// имя можно не звать, если отбирает подстрока
	if (!*name && !(f.any && *f.any)) {
		api_respond_error(fd, 400, "name or any is required");
		return false;
	}
	if (api_qget(query, "sub", v, sizeof v))
		*sub = !strcmp(v, "1") || !strcasecmp(v, "true");
	f.subdomains = *sub;
	if (!table_query(a->e->tbl, s, name, strlen(name), &f)) {
		api_respond_error(fd, 503, "out of memory");
		return false;
	}
	if (s->n && sort == SORT_NAME)
		qsort(s->v, s->n, sizeof(entry *), cmp_entry);
	else if (s->n && sort == SORT_ADDR)
		qsort(s->v, s->n, sizeof(entry *), cmp_addr);
	return true;
}

static void h_query(api *a, int fd, const char *query)
{
	tsnap s;
	bool sub;
	char name[HOST_MAX_LEN + 1];
	if (!select_names(a, fd, query, SORT_NAME, &s, name, sizeof name, &sub))
		return;
	jout o;
	jo_init(&o);
	jo_lit(&o, "{\"entries\":[");
	for (size_t i = 0; i < s.n; i++) {
		if (!i || entry_name(s.v[i]) != entry_name(s.v[i - 1])) {
			if (i)
				jo_lit(&o, "]}");
			if (i)
				jo_c(&o, ',');
			jo_lit(&o, "{\"name\":");
			jo_str(&o, entry_name(s.v[i]), s.v[i]->name->len);
			jo_lit(&o, ",\"addresses\":[");
		} else {
			jo_c(&o, ',');
		}
		jo_c(&o, '{');
		put_addr(&o, s.v[i]);
	}
	if (s.n)
		jo_lit(&o, "]}");
	jo_lit(&o, "]}");
	table_snap_free(&s);
	api_respond_json(fd, 200, &o);
}

static void h_ips(api *a, int fd, const char *query)
{
	tsnap s;
	bool sub;
	char v[16], name[HOST_MAX_LEN + 1];
	if (!select_names(a, fd, query, SORT_ADDR, &s, name, sizeof name, &sub))
		return;
	bool cidr = api_qget(query, "format", v, sizeof v) && !strcmp(v, "cidr");
	jout o;
	jo_init(&o);
	jo_lit(&o, "{\"name\":");
	jo_str(&o, name, strlen(name));
	jo_lit(&o, ",\"sub\":");
	jo_bool(&o, sub);
	jo_lit(&o, cidr ? ",\"cidrs\":[" : ",\"ips\":[");
	for (size_t i = 0; i < s.n; i++) {
		char text[ADDR_STR_LEN];
		if (cidr)
			addr_format_cidr(&s.v[i]->addr, text, sizeof text);
		else
			addr_format(&s.v[i]->addr, text, sizeof text);
		if (i)
			jo_c(&o, ',');
		jo_str(&o, text, strlen(text));
	}
	jo_lit(&o, "]}");
	table_snap_free(&s);
	api_respond_json(fd, 200, &o);
}

static void h_dump(api *a, int fd, const char *query)
{
	char suffix[HOST_MAX_LEN + 1], anybuf[HOST_MAX_LEN + 1], v[32];
	tfilter f;
	fill_filter(query, &f, suffix, sizeof suffix, anybuf, sizeof anybuf);
	uint64_t since = api_qget(query, "since", v, sizeof v) ? strtoull(v, NULL, 10) : 0;
	uint32_t epoch = api_qget(query, "epoch", v, sizeof v) ? (uint32_t)strtoul(v, NULL, 10) : 0;
	tsnap s;
	bool full;
	uint64_t seq;
	uint32_t ep;
	if (!table_since(a->e->tbl, &s, &f, since, epoch, &full, &seq, &ep)) {
		api_respond_error(fd, 503, "out of memory");
		return;
	}
	jout o;
	jo_init(&o);
	jo_lit(&o, "{\"epoch\":");
	jo_int(&o, ep);
	jo_lit(&o, ",\"seq\":");
	jo_int(&o, (long long)seq);
	jo_lit(&o, ",\"full\":");
	jo_bool(&o, full);
	jo_lit(&o, ",\"entries\":[");
	for (size_t i = 0; i < s.n; i++) {
		if (i)
			jo_c(&o, ',');
		jo_lit(&o, "{\"name\":");
		jo_str(&o, entry_name(s.v[i]), s.v[i]->name->len);
		jo_c(&o, ',');
		put_addr(&o, s.v[i]);
	}
	jo_lit(&o, "]}");
	table_snap_free(&s);
	api_respond_json(fd, 200, &o);
}

static void h_reverse(api *a, int fd, const char *query)
{
	char ip[ADDR_STR_LEN], suffix[HOST_MAX_LEN + 1], anybuf[HOST_MAX_LEN + 1];
	ipaddr addr;
	if (!api_qget(query, "ip", ip, sizeof ip) || !addr_parse(&addr, ip)) {
		api_respond_error(fd, 400, "ip is required");
		return;
	}
	tfilter f;
	fill_filter(query, &f, suffix, sizeof suffix, anybuf, sizeof anybuf);
	tsnap s;
	if (!table_reverse(a->e->tbl, &s, &addr, &f)) {
		api_respond_error(fd, 503, "out of memory");
		return;
	}
	if (s.n)
		qsort(s.v, s.n, sizeof(entry *), cmp_entry);
	jout o;
	jo_init(&o);
	jo_lit(&o, "{\"ip\":");
	jo_str(&o, ip, strlen(ip));
	jo_lit(&o, ",\"names\":[");
	for (size_t i = 0; i < s.n; i++) {
		if (i)
			jo_c(&o, ',');
		jo_lit(&o, "{\"name\":");
		jo_str(&o, entry_name(s.v[i]), s.v[i]->name->len);
		jo_lit(&o, ",\"proto\":");
		put_proto(&o, s.v[i]->proto);
		jo_lit(&o, ",\"origin\":");
		jo_str(&o, origin_name(s.v[i]->origin), strlen(origin_name(s.v[i]->origin)));
		jo_lit(&o, ",\"last_seen\":");
		jo_int(&o, (long long)s.v[i]->last_wall);
		jo_lit(&o, ",\"hits\":");
		jo_int(&o, s.v[i]->hits);
		jo_c(&o, '}');
	}
	jo_lit(&o, "]}");
	table_snap_free(&s);
	api_respond_json(fd, 200, &o);
}

static void h_stats(api *a, int fd)
{
	engine *e = a->e;
	uint64_t names, entries, hits, seq;
	uint32_t epoch;
	size_t mem;
	table_stats(e->tbl, &names, &entries, &hits, &seq, &epoch, &mem);
	jout o;
	jo_init(&o);
	jo_lit(&o, "{\"version\":");
	jo_str(&o, sniq_version, strlen(sniq_version));
	jo_lit(&o, ",\"uptime_s\":");
	jo_int(&o, (long long)((now_ms() - e->started_ms) / 1000));
	jo_lit(&o, ",\"packets\":");
	jo_int(&o, (long long)e->pkts);
	jo_lit(&o, ",\"parse_fail\":");
	jo_int(&o, (long long)e->parse_fail);
	jo_lit(&o, ",\"kernel_drops\":");
	jo_int(&o, (long long)e->drops);
	jo_lit(&o, ",\"local_dst_skipped\":");
	jo_int(&o, (long long)e->local_dst);
	jo_lit(&o, ",\"transit_duplicates\":");
	jo_int(&o, (long long)e->dups);
	jo_lit(&o, ",\"observations\":");
	jo_int(&o, (long long)e->observations);
	jo_lit(&o, ",\"changes\":");
	jo_int(&o, (long long)e->logged);
	jo_lit(&o, ",\"table\":{\"names\":");
	jo_int(&o, (long long)names);
	jo_lit(&o, ",\"addresses\":");
	jo_int(&o, (long long)entries);
	jo_lit(&o, ",\"hits\":");
	jo_int(&o, (long long)hits);
	jo_lit(&o, ",\"seq\":");
	jo_int(&o, (long long)seq);
	jo_lit(&o, ",\"epoch\":");
	jo_int(&o, epoch);
	jo_lit(&o, ",\"memory\":");
	jo_int(&o, (long long)mem);
	jo_lit(&o, "},\"flows\":{\"memory\":");
	jo_int(&o, (long long)engine_memory(e));
	jo_lit(&o, ",\"skipped\":");
	jo_int(&o, (long long)e->flow_skip);
	jo_lit(&o, ",\"dead\":");
	jo_int(&o, (long long)e->flow_dead);
	jo_lit(&o, "},\"quic\":{\"skipped\":");
	jo_int(&o, (long long)e->quic_skip);
	jo_lit(&o, ",\"dead\":");
	jo_int(&o, (long long)e->quic_dead);
	jo_lit(&o, "},\"sources\":");
	pthread_mutex_lock(&a->cfg_mu);
	jo_str(&o, a->sources ? a->sources : "", a->sources ? strlen(a->sources) : 0);
	pthread_mutex_unlock(&a->cfg_mu);
	jo_c(&o, '}');
	api_respond_json(fd, 200, &o);
}

static void h_config(api *a, int fd)
{
	jout o;
	jo_init(&o);
	pthread_mutex_lock(&a->cfg_mu);
	config_json(&a->cfg, &o);
	pthread_mutex_unlock(&a->cfg_mu);
	api_respond_json(fd, 200, &o);
}

static bool send_line(int fd, jout *o)
{
	jo_c(o, '\n');
	bool ok = api_send_all(fd, o->buf ? o->buf : "", o->len);
	jo_free(o);
	return ok;
}

static bool send_events(int fd, const tsnap *s)
{
	for (size_t i = 0; i < s->n; i++) {
		jout o;
		jo_init(&o);
		jo_lit(&o, "{\"type\":\"entry\",\"name\":");
		jo_str(&o, entry_name(s->v[i]), s->v[i]->name->len);
		jo_c(&o, ',');
		put_addr(&o, s->v[i]);
		if (!send_line(fd, &o))
			return false;
	}
	return true;
}

static void h_events(api *a, int fd, const char *query)
{
	static const char head[] = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
	table *t = a->e->tbl;
	char suffix[HOST_MAX_LEN + 1], anybuf[HOST_MAX_LEN + 1];
	tfilter f;
	fill_filter(query, &f, suffix, sizeof suffix, anybuf, sizeof anybuf);
	if (!api_send_all(fd, head, sizeof head - 1))
		return;
	uint64_t seq = 0, next;
	uint32_t epoch = 0, next_epoch;
	bool full;
	for (;;) {
		tsnap s;
		if (!table_since(t, &s, &f, seq, epoch, &full, &next, &next_epoch))
			return;
		jout o;
		jo_init(&o);
		bool ok = true;
		if (full) {
			jo_lit(&o, seq ? "{\"type\":\"resync\"}" : "{\"type\":\"hello\",\"seq\":");
			if (!seq) {
				jo_int(&o, (long long)next);
				jo_lit(&o, ",\"epoch\":");
				jo_int(&o, next_epoch);
				jo_c(&o, '}');
			}
			ok = send_line(fd, &o);
		} else {
			jo_free(&o);
		}
		if (ok)
			ok = send_events(fd, &s);
		table_snap_free(&s);
		if (!ok)
			return;
		seq = next;
		epoch = next_epoch;
		while (!api_stopping(a) && !table_wait(t, seq, epoch, EVENT_PERIOD_MS))
			;
		if (api_stopping(a))
			return;
	}
}

void api_dispatch(api *a, int fd, const char *method, const char *path, const char *query)
{
	jout o;
	if (!strcmp(method, "POST") && !strcmp(path, "/api/v1/table/clear")) {
		table_clear(a->e->tbl);
		jo_init(&o);
		jo_lit(&o, "{\"ok\":true}");
		api_respond_json(fd, 200, &o);
		return;
	}
	if (strcmp(method, "GET") && strcmp(method, "HEAD")) {
		api_respond_error(fd, 405, "method not allowed");
		return;
	}
	if (!strcmp(path, "/api/v1/query"))
		h_query(a, fd, query);
	else if (!strcmp(path, "/api/v1/ips"))
		h_ips(a, fd, query);
	else if (!strcmp(path, "/api/v1/dump"))
		h_dump(a, fd, query);
	else if (!strcmp(path, "/api/v1/reverse"))
		h_reverse(a, fd, query);
	else if (!strcmp(path, "/api/v1/stats"))
		h_stats(a, fd);
	else if (!strcmp(path, "/api/v1/config"))
		h_config(a, fd);
	else if (!strcmp(path, "/api/v1/version")) {
		jo_init(&o);
		jo_lit(&o, "{\"name\":\"sniq\",\"version\":");
		jo_str(&o, sniq_version, strlen(sniq_version));
		jo_c(&o, '}');
		api_respond_json(fd, 200, &o);
	} else if (!strcmp(path, "/api/v1/events"))
		h_events(a, fd, query);
	else
		api_respond_error(fd, 404, "not found");
}
