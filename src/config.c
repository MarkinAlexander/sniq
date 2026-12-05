#include "config.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void copy_str(char *dst, size_t cap, const char *src)
{
	snprintf(dst, cap, "%s", src);
}

void config_default(config *c)
{
	memset(c, 0, sizeof *c);
	copy_str(c->listen, sizeof c->listen, "127.0.0.1:8096");
	c->own_traffic = true;
	c->skip_mark = 0x40000000;
	c->skip_mask = 0x40000000;
	c->tls.v[0] = 443;
	c->tls.n = 1;
	c->quic.v[0] = 443;
	c->quic.n = 1;
	c->http.v[0] = 80;
	c->http.n = 1;
	c->max_names = 20000;
	c->max_entries = 60000;
	c->max_addr_per_name = 16;
	c->ttl = 86400;
	c->refresh = 300;
	c->flow_max = 2048;
	c->flow_idle_ms = 15000;
	c->flow_buf_limit = 256;
	c->quic_max = 1024;
	c->quic_idle_ms = 30000;
	c->api_max_conn = 16;
}

void config_release(config *c)
{
	for (int i = 0; i < c->n_interfaces; i++)
		free(c->interfaces[i]);
	c->n_interfaces = 0;
}

int portset_has(const portset *ps, uint16_t port)
{
	for (int i = 0; i < ps->n; i++)
		if (ps->v[i] == port)
			return 1;
	return 0;
}

static bool portset_add(portset *ps, long port)
{
	if (port < 1 || port > 65535 || ps->n == PORTS_MAX || portset_has(ps, (uint16_t)port))
		return false;
	ps->v[ps->n++] = (uint16_t)port;
	return true;
}

bool parse_portset(portset *ps, const char *csv, char *err, size_t errcap)
{
	portset tmp = { 0 };
	char buf[512];
	if (!csv || strlen(csv) >= sizeof buf) {
		snprintf(err, errcap, "port list too long");
		return false;
	}
	strcpy(buf, csv);
	for (char *s = buf, *tok = strtok(s, ", "); tok; tok = strtok(NULL, ", ")) {
		uint32_t port;
		if (!parse_u32(tok, &port) || !portset_add(&tmp, (long)port)) {
			snprintf(err, errcap, "bad port %s (unique 1..65535, at most %d per list)", tok, PORTS_MAX);
			return false;
		}
	}
	if (!tmp.n) {
		snprintf(err, errcap, "empty port list");
		return false;
	}
	*ps = tmp;
	return true;
}

bool split_hostport(const char *s, char *host, size_t hostcap, uint16_t *port)
{
	const char *colon;
	if (*s == '[') {
		const char *close = strchr(s, ']');
		if (!close || close[1] != ':' || (size_t)(close - s - 1) >= hostcap)
			return false;
		memcpy(host, s + 1, (size_t)(close - s - 1));
		host[close - s - 1] = 0;
		colon = close + 1;
	} else {
		colon = strrchr(s, ':');
		if (!colon || (size_t)(colon - s) >= hostcap)
			return false;
		memcpy(host, s, (size_t)(colon - s));
		host[colon - s] = 0;
	}
	uint32_t p;
	if (!parse_u32(colon + 1, &p) || p < 1 || p > 65535)
		return false;
	*port = (uint16_t)p;
	return true;
}

static bool ports_from_json(portset *ps, const jval *v, const char *what, char *err, size_t errcap)
{
	portset tmp = { 0 };
	if (v->t == JNULL || (v->t == JARR && !v->n)) {
		*ps = tmp;
		return true;
	}
	if (v->t == JSTR) {
		if (!parse_portset(&tmp, v->str, err, errcap))
			return false;
	} else if (v->t == JARR) {
		for (size_t i = 0; i < v->n; i++) {
			long port = json_int(v->items[i], -1);
			if (!portset_add(&tmp, port)) {
				snprintf(err, errcap, "ports.%s[%zu]: bad or duplicate port %ld", what, i, port);
				return false;
			}
		}
	} else if (v->t == JNUM) {
		long port = json_int(v, -1);
		if (!portset_add(&tmp, port)) {
			snprintf(err, errcap, "ports.%s: bad port %ld", what, port);
			return false;
		}
	} else {
		snprintf(err, errcap, "ports.%s: expected number, string or array", what);
		return false;
	}
	if (!tmp.n) {
		snprintf(err, errcap, "ports.%s: empty", what);
		return false;
	}
	*ps = tmp;
	return true;
}

static bool copy_fixed(char *dst, size_t cap, const char *src, const char *what, char *err, size_t errcap)
{
	if (strlen(src) >= cap) {
		snprintf(err, errcap, "%s: too long", what);
		return false;
	}
	strcpy(dst, src);
	return true;
}

bool config_apply_json(config *c, const jval *root, char *err, size_t errcap)
{
	if (!root)
		return true;
	if (root->t != JOBJ) {
		snprintf(err, errcap, "config root must be an object");
		return false;
	}
	const jval *v;
	if ((v = json_obj_get(root, "listen"))) {
		const char *s = json_str(v);
		char host[64];
		uint16_t port;
		if (!s || strlen(s) >= sizeof c->listen || !split_hostport(s, host, sizeof host, &port)) {
			snprintf(err, errcap, "listen: expected host:port");
			return false;
		}
		strcpy(c->listen, s);
	}
	if ((v = json_obj_get(root, "interfaces"))) {
		char *names[INTERFACES_MAX];
		int n = 0;
		if (v->t != JARR && v->t != JNULL) {
			snprintf(err, errcap, "interfaces: expected array");
			return false;
		}
		for (size_t i = 0; v->t == JARR && i < v->n; i++) {
			const char *s = json_str(v->items[i]);
			if (!s || !*s || strlen(s) >= 32 || n == INTERFACES_MAX) {
				snprintf(err, errcap, "interfaces[%zu]: bad name (max %d, up to %d chars)", i, INTERFACES_MAX, 31);
				for (int k = 0; k < n; k++)
					free(names[k]);
				return false;
			}
			names[n++] = strdup(s);
		}
		for (int i = 0; i < n; i++) {
			bool dup = false;
			for (int k = 0; k < i; k++)
				if (!strcmp(names[i], names[k]))
					dup = true;
			if (dup) {
				free(names[i]);
				names[i] = names[--n];
				i--;
			}
		}
		config_release(c);
		for (int i = 0; i < n; i++)
			c->interfaces[i] = names[i];
		c->n_interfaces = n;
		c->lan_off = false;
		for (int i = 0; i < n; i++)
			if (!strcmp(names[i], "none"))
				c->lan_off = true;
		if (c->lan_off)
			config_release(c);
	}
	if ((v = json_obj_get(root, "own_traffic")))
		c->own_traffic = json_bool(v, c->own_traffic);
	if ((v = json_obj_get(root, "skip_mark"))) {
		const char *s = json_str(v);
		uint32_t mark = 0, mask = 0;
		bool ok = false;
		if (s) {
			char buf[64];
			if (strlen(s) < sizeof buf) {
				strcpy(buf, s);
				char *slash = strchr(buf, '/');
				if (slash)
					*slash = 0;
				ok = parse_u32(buf, &mark) && (slash ? parse_u32(slash + 1, &mask) : (mask = 0xFFFFFFFFu, true));
			}
		} else if (v->t == JNUM) {
			mark = (uint32_t)json_int(v, 0);
			mask = 0xFFFFFFFFu;
			ok = true;
		} else if (v->t == JNULL) {
			mark = mask = 0;
			ok = true;
		}
		if (!ok) {
			snprintf(err, errcap, "skip_mark: expected \"value/mask\" or null");
			return false;
		}
		c->skip_mark = mark & mask;
		c->skip_mask = mask;
	}
	if ((v = json_obj_get(root, "ports")) && v->t == JOBJ) {
		const jval *p;
		if ((p = json_obj_get(v, "tls")) && !ports_from_json(&c->tls, p, "tls", err, errcap))
			return false;
		if ((p = json_obj_get(v, "quic")) && !ports_from_json(&c->quic, p, "quic", err, errcap))
			return false;
		if ((p = json_obj_get(v, "http")) && !ports_from_json(&c->http, p, "http", err, errcap))
			return false;
	}
	if ((v = json_obj_get(root, "table")) && v->t == JOBJ) {
		const jval *p;
		if ((p = json_obj_get(v, "max_names")))
			c->max_names = (int)json_int(p, c->max_names);
		if ((p = json_obj_get(v, "max_entries")))
			c->max_entries = (int)json_int(p, c->max_entries);
		if ((p = json_obj_get(v, "max_addresses_per_name")))
			c->max_addr_per_name = (int)json_int(p, c->max_addr_per_name);
		if ((p = json_obj_get(v, "ttl")))
			c->ttl = (int)json_int(p, c->ttl);
		if ((p = json_obj_get(v, "refresh")))
			c->refresh = (int)json_int(p, c->refresh);
	}
	if ((v = json_obj_get(root, "capture_local_dst")))
		c->capture_local_dst = json_bool(v, c->capture_local_dst);
	if ((v = json_obj_get(root, "allow_remote")))
		c->allow_remote = json_bool(v, c->allow_remote);
	const struct { const char *key; char *dst; size_t cap; } strings[] = {
		{ "state_file", c->state_file, sizeof c->state_file },
		{ "token", c->token, sizeof c->token },
		{ "pidfile", c->pidfile, sizeof c->pidfile },
	};
	for (size_t i = 0; i < 3; i++) {
		v = json_obj_get(root, strings[i].key);
		if (!v || v->t == JNULL)
			continue;
		if (v->t != JSTR) {
			snprintf(err, errcap, "%s: expected a string", strings[i].key);
			return false;
		}
		if (!copy_fixed(strings[i].dst, strings[i].cap, v->str, strings[i].key, err, errcap))
			return false;
	}
	return true;
}

bool config_validate(const config *c, char *err, size_t errcap)
{
	char host[64];
	uint16_t port;
	if (!split_hostport(c->listen, host, sizeof host, &port)) {
		snprintf(err, errcap, "listen: expected host:port");
		return false;
	}
	ipaddr a;
	if (*host && !addr_parse(&a, host)) {
		snprintf(err, errcap, "listen: bad address %s", host);
		return false;
	}
	bool loopback = *host && addr_is_loopback(&a);
	if (!loopback && !c->allow_remote) {
		snprintf(err, errcap, "listen %s is not loopback: set allow_remote to expose the table", c->listen);
		return false;
	}
	if (c->max_names < 16 || c->max_names > 2000000 || c->max_entries < c->max_names || c->max_addr_per_name < 1 || c->ttl < 10 || c->refresh < 1) {
		snprintf(err, errcap, "table limits out of range");
		return false;
	}
	if (c->flow_max < 16 || c->quic_max < 16 || c->flow_idle_ms < 100 || c->quic_idle_ms < 1000) {
		snprintf(err, errcap, "flow limits out of range");
		return false;
	}
	if (!c->tls.n && !c->http.n && !c->quic.n) {
		snprintf(err, errcap, "all port lists are empty");
		return false;
	}
	return true;
}

bool config_load_file(config *c, const char *path, char *err, size_t errcap)
{
	size_t len;
	char *data = read_file(path, &len);
	if (!data) {
		snprintf(err, errcap, "cannot read %s", path);
		return false;
	}
	char jerr[160];
	jval *root = json_parse(data, len, jerr, sizeof jerr);
	free(data);
	if (!root) {
		snprintf(err, errcap, "%s: %s", path, jerr);
		return false;
	}
	bool ok = config_apply_json(c, root, err, errcap);
	json_free(root);
	return ok;
}

void config_json(const config *c, jout *o)
{
	jo_lit(o, "{\"listen\":");
	jo_str(o, c->listen, strlen(c->listen));
	jo_lit(o, ",\"interfaces\":[");
	if (c->lan_off)
		jo_lit(o, "\"none\"");
	for (int i = 0; i < c->n_interfaces; i++) {
		if (i)
			jo_c(o, ',');
		jo_str(o, c->interfaces[i], strlen(c->interfaces[i]));
	}
	jo_lit(o, "],\"own_traffic\":");
	jo_bool(o, c->own_traffic);
	jo_lit(o, ",\"skip_mark\":");
	if (c->skip_mask) {
		char x[40];
		snprintf(x, sizeof x, "\"0x%08x/0x%08x\"", c->skip_mark, c->skip_mask);
		jo_lit(o, x);
	} else {
		jo_lit(o, "null");
	}
	jo_lit(o, ",\"ports\":{\"tls\":[");
	for (int i = 0; i < c->tls.n; i++) {
		if (i)
			jo_c(o, ',');
		jo_int(o, c->tls.v[i]);
	}
	jo_lit(o, "],\"quic\":[");
	for (int i = 0; i < c->quic.n; i++) {
		if (i)
			jo_c(o, ',');
		jo_int(o, c->quic.v[i]);
	}
	jo_lit(o, "],\"http\":[");
	for (int i = 0; i < c->http.n; i++) {
		if (i)
			jo_c(o, ',');
		jo_int(o, c->http.v[i]);
	}
	jo_lit(o, "]},\"table\":{\"max_names\":");
	jo_int(o, c->max_names);
	jo_lit(o, ",\"max_entries\":");
	jo_int(o, c->max_entries);
	jo_lit(o, ",\"max_addresses_per_name\":");
	jo_int(o, c->max_addr_per_name);
	jo_lit(o, ",\"ttl\":");
	jo_int(o, c->ttl);
	jo_lit(o, ",\"refresh\":");
	jo_int(o, c->refresh);
	jo_lit(o, "},\"capture_local_dst\":");
	jo_bool(o, c->capture_local_dst);
	jo_lit(o, ",\"allow_remote\":");
	jo_bool(o, c->allow_remote);
	jo_lit(o, ",\"state_file\":");
	jo_str(o, c->state_file, strlen(c->state_file));
	jo_lit(o, ",\"token_set\":");
	jo_bool(o, *c->token != 0);
	jo_c(o, '}');
}
