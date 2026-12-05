#include "json.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 32

typedef struct {
	const char *s, *start, *end;
	char err[160];
	bool oom;
} jpar;

static void jfail(jpar *p, const char *msg)
{
	if (!p->err[0])
		snprintf(p->err, sizeof p->err, "%s at offset %ld", msg, (long)(p->s - p->start));
}

static jval *jnew(jpar *p, jtype t)
{
	jval *v = calloc(1, sizeof *v);
	if (!v) {
		p->oom = true;
		jfail(p, "out of memory");
		return NULL;
	}
	v->t = t;
	return v;
}

static void jskip(jpar *p)
{
	while (p->s < p->end && (*p->s == ' ' || *p->s == '\t' || *p->s == '\n' || *p->s == '\r'))
		p->s++;
}

static bool jappend(jpar *p, jval *v, char *key, jval *item)
{
	if (v->n == v->cap) {
		size_t nc = v->cap ? v->cap * 2 : 8;
		jval **ni = realloc(v->items, nc * sizeof *ni);
		if (!ni)
			goto oom;
		v->items = ni;
		if (v->t == JOBJ) {
			char **nk = realloc(v->keys, nc * sizeof *nk);
			if (!nk)
				goto oom;
			v->keys = nk;
		}
		v->cap = nc;
	}
	v->items[v->n] = item;
	if (v->t == JOBJ)
		v->keys[v->n] = key;
	v->n++;
	return true;
oom:
	p->oom = true;
	free(key);
	return false;
}

static void utf8_put(char *out, size_t *n, uint32_t cp)
{
	if (cp < 0x80) {
		out[(*n)++] = (char)cp;
	} else if (cp < 0x800) {
		out[(*n)++] = (char)(0xc0 | (cp >> 6));
		out[(*n)++] = (char)(0x80 | (cp & 0x3f));
	} else if (cp < 0x10000) {
		out[(*n)++] = (char)(0xe0 | (cp >> 12));
		out[(*n)++] = (char)(0x80 | ((cp >> 6) & 0x3f));
		out[(*n)++] = (char)(0x80 | (cp & 0x3f));
	} else {
		out[(*n)++] = (char)(0xf0 | (cp >> 18));
		out[(*n)++] = (char)(0x80 | ((cp >> 12) & 0x3f));
		out[(*n)++] = (char)(0x80 | ((cp >> 6) & 0x3f));
		out[(*n)++] = (char)(0x80 | (cp & 0x3f));
	}
}

static bool jhex4(jpar *p, uint32_t *out)
{
	if (p->end - p->s < 4) {
		jfail(p, "truncated escape");
		return false;
	}
	uint32_t v = 0;
	for (int i = 0; i < 4; i++) {
		char c = p->s[i];
		v <<= 4;
		if (c >= '0' && c <= '9')
			v |= (uint32_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v |= (uint32_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			v |= (uint32_t)(c - 'A' + 10);
		else {
			jfail(p, "bad escape");
			return false;
		}
	}
	p->s += 4;
	*out = v;
	return true;
}

static bool jgrow(jpar *p, char **buf, size_t *cap, size_t need)
{
	if (need < *cap)
		return true;
	size_t nc = *cap;
	while (need >= nc)
		nc *= 2;
	char *nb = realloc(*buf, nc);
	if (!nb) {
		p->oom = true;
		return false;
	}
	*buf = nb;
	*cap = nc;
	return true;
}

static char *jstring(jpar *p)
{
	p->s++;
	size_t cap = 32, n = 0;
	char *buf = malloc(cap);
	if (!buf) {
		p->oom = true;
		return NULL;
	}
	while (p->s < p->end && *p->s != '"') {
		unsigned char c = (unsigned char)*p->s;
		uint32_t cp;
		bool esc = false;
		if (c < 0x20) {
			jfail(p, "control character in string");
			goto fail;
		}
		if (c == '\\') {
			esc = true;
			p->s++;
			if (p->s == p->end) {
				jfail(p, "truncated string");
				goto fail;
			}
			char e = *p->s++;
			switch (e) {
			case '"': cp = '"'; break;
			case '\\': cp = '\\'; break;
			case '/': cp = '/'; break;
			case 'b': cp = 8; break;
			case 'f': cp = 12; break;
			case 'n': cp = 10; break;
			case 'r': cp = 13; break;
			case 't': cp = 9; break;
			case 'u':
				if (!jhex4(p, &cp))
					goto fail;
				if (cp >= 0xd800 && cp <= 0xdbff && p->end - p->s >= 6 && p->s[0] == '\\' && p->s[1] == 'u') {
					uint32_t lo;
					p->s += 2;
					if (!jhex4(p, &lo))
						goto fail;
					if (lo >= 0xdc00 && lo <= 0xdfff)
						cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
				}
				break;
			default:
				jfail(p, "bad escape");
				goto fail;
			}
		} else {
			p->s++;
			cp = c;
		}
		if (!jgrow(p, &buf, &cap, n + 5)) {
			p->oom = true;
			goto fail;
		}
		if (esc)
			utf8_put(buf, &n, cp);
		else
			buf[n++] = (char)c;
	}
	if (p->s == p->end) {
		jfail(p, "unterminated string");
		goto fail;
	}
	p->s++;
	buf[n] = 0;
	return buf;
fail:
	free(buf);
	return NULL;
}

static jval *jvalue(jpar *p, int depth);

static jval *jcontainer(jpar *p, int depth, jtype t)
{
	jval *v = jnew(p, t);
	if (!v)
		return NULL;
	char close = t == JOBJ ? '}' : ']';
	p->s++;
	jskip(p);
	if (p->s < p->end && *p->s == close) {
		p->s++;
		return v;
	}
	while (p->s < p->end) {
		char *key = NULL;
		if (t == JOBJ) {
			if (*p->s != '"') {
				jfail(p, "expected key");
				break;
			}
			if (!(key = jstring(p)))
				break;
			jskip(p);
			if (p->s == p->end || *p->s != ':') {
				jfail(p, "expected :");
				free(key);
				break;
			}
			p->s++;
		}
		jval *item = jvalue(p, depth + 1);
		if (!item) {
			free(key);
			break;
		}
		if (!jappend(p, v, key, item)) {
			json_free(item);
			break;
		}
		jskip(p);
		if (p->s == p->end) {
			jfail(p, "unterminated container");
			break;
		}
		if (*p->s == ',') {
			p->s++;
			jskip(p);
			continue;
		}
		if (*p->s == close) {
			p->s++;
			return v;
		}
		jfail(p, "expected , or closing bracket");
		break;
	}
	jfail(p, "unterminated container");
	json_free(v);
	return NULL;
}

static jval *jliteral(jpar *p, const char *word, size_t n, int b)
{
	if ((size_t)(p->end - p->s) < n || memcmp(p->s, word, n)) {
		jfail(p, "bad literal");
		return NULL;
	}
	p->s += n;
	jval *v = jnew(p, b < 0 ? JNULL : JBOOL);
	if (v)
		v->b = b > 0;
	return v;
}

static jval *jvalue(jpar *p, int depth)
{
	jskip(p);
	if (p->s == p->end) {
		jfail(p, "unexpected end");
		return NULL;
	}
	if (depth > JSON_MAX_DEPTH) {
		jfail(p, "nesting too deep");
		return NULL;
	}
	char c = *p->s;
	if (c == '{')
		return jcontainer(p, depth, JOBJ);
	if (c == '[')
		return jcontainer(p, depth, JARR);
	if (c == '"') {
		jval *v = jnew(p, JSTR);
		if (!v)
			return NULL;
		if (!(v->str = jstring(p))) {
			free(v);
			return NULL;
		}
		return v;
	}
	if (c == 't')
		return jliteral(p, "true", 4, 1);
	if (c == 'f')
		return jliteral(p, "false", 5, 0);
	if (c == 'n')
		return jliteral(p, "null", 4, -1);
	if (c == '-' || (c >= '0' && c <= '9')) {
		char *end;
		errno = 0;
		double d = strtod(p->s, &end);
		if (end == p->s || errno == ERANGE) {
			jfail(p, "bad number");
			return NULL;
		}
		p->s = end;
		jval *v = jnew(p, JNUM);
		if (v)
			v->num = d;
		return v;
	}
	jfail(p, "unexpected character");
	return NULL;
}

jval *json_parse(const char *s, size_t len, char *err, size_t errcap)
{
	jpar p = { .s = s, .start = s, .end = s + len };
	if (err && errcap)
		err[0] = 0;
	jval *v = jvalue(&p, 0);
	if (v) {
		jskip(&p);
		if (p.s != p.end) {
			jfail(&p, "trailing characters");
			json_free(v);
			v = NULL;
		}
	}
	if (!v && err && errcap)
		snprintf(err, errcap, "%s", p.oom ? "out of memory" : p.err);
	return v;
}

void json_free(jval *v)
{
	if (!v)
		return;
	for (size_t i = 0; i < v->n; i++) {
		json_free(v->items[i]);
		if (v->keys)
			free(v->keys[i]);
	}
	free(v->items);
	free(v->keys);
	free(v->str);
	free(v);
}

jval *json_obj_get(const jval *o, const char *key)
{
	if (!o || o->t != JOBJ)
		return NULL;
	for (size_t i = 0; i < o->n; i++)
		if (!strcmp(o->keys[i], key))
			return o->items[i];
	return NULL;
}

size_t json_len(const jval *v)
{
	return v ? v->n : 0;
}

jval *json_at(const jval *v, size_t i)
{
	return v && i < v->n ? v->items[i] : NULL;
}

const char *json_key(const jval *v, size_t i)
{
	return v && v->keys && i < v->n ? v->keys[i] : NULL;
}

long json_int(const jval *v, long def)
{
	if (!v || v->t != JNUM || v->num != (double)(long long)v->num)
		return def;
	return (long)v->num;
}

const char *json_str(const jval *v)
{
	return v && v->t == JSTR ? v->str : NULL;
}

bool json_bool(const jval *v, bool def)
{
	return v && v->t == JBOOL ? v->b != 0 : def;
}

static bool joroom(jout *o, size_t n)
{
	if (o->oom)
		return false;
	if (o->len + n + 1 > o->cap) {
		size_t nc = o->cap ? o->cap : 256;
		while (o->len + n + 1 > nc)
			nc *= 2;
		char *nb = realloc(o->buf, nc);
		if (!nb) {
			o->oom = true;
			free(o->buf);
			o->buf = NULL;
			return false;
		}
		o->buf = nb;
		o->cap = nc;
	}
	return true;
}

void jo_init(jout *o)
{
	memset(o, 0, sizeof *o);
}

void jo_free(jout *o)
{
	free(o->buf);
	jo_init(o);
}

bool jo_ok(const jout *o)
{
	return !o->oom;
}

void jo_raw(jout *o, const char *s, size_t n)
{
	if (!joroom(o, n))
		return;
	memcpy(o->buf + o->len, s, n);
	o->len += n;
	o->buf[o->len] = 0;
}

void jo_lit(jout *o, const char *s)
{
	jo_raw(o, s, strlen(s));
}

void jo_c(jout *o, char c)
{
	jo_raw(o, &c, 1);
}

void jo_int(jout *o, long long v)
{
	char x[24];
	jo_raw(o, x, (size_t)snprintf(x, sizeof x, "%lld", v));
}

void jo_bool(jout *o, bool v)
{
	jo_lit(o, v ? "true" : "false");
}

static int utf8_check(const uint8_t *s, size_t n)
{
	uint8_t c = s[0];
	int len;
	uint32_t cp;
	if (c < 0x80)
		return 1;
	if ((c & 0xe0) == 0xc0) {
		len = 2;
		cp = c & 0x1f;
	} else if ((c & 0xf0) == 0xe0) {
		len = 3;
		cp = c & 0x0f;
	} else if ((c & 0xf8) == 0xf0) {
		len = 4;
		cp = c & 0x07;
	} else {
		return 0;
	}
	if (n < (size_t)len)
		return 0;
	for (int i = 1; i < len; i++) {
		if ((s[i] & 0xc0) != 0x80)
			return 0;
		cp = (cp << 6) | (s[i] & 0x3f);
	}
	if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10ffff)))
		return 0;
	if (cp >= 0xd800 && cp <= 0xdfff)
		return 0;
	return len;
}

void jo_str(jout *o, const char *s, size_t n)
{
	jo_c(o, '"');
	for (size_t i = 0; i < n && jo_ok(o);) {
		unsigned char c = (unsigned char)s[i];
		char x[8];
		int l;
		if (c == '"' || c == '\\') {
			x[0] = '\\';
			x[1] = (char)c;
			jo_raw(o, x, 2);
			i++;
		} else if (c < 0x20 || c == 0x7f) {
			snprintf(x, sizeof x, "\\u%04x", c);
			jo_raw(o, x, 6);
			i++;
		} else if (c < 0x80) {
			jo_c(o, (char)c);
			i++;
		} else if ((l = utf8_check((const uint8_t *)s + i, n - i)) > 0) {
			jo_raw(o, s + i, (size_t)l);
			i += (size_t)l;
		} else {
			snprintf(x, sizeof x, "\\u%04x", c);
			jo_raw(o, x, 6);
			i++;
		}
	}
	jo_c(o, '"');
}

void jo_key(jout *o, const char *k)
{
	jo_str(o, k, strlen(k));
	jo_c(o, ':');
}
