#ifndef SNIQ_JSON_H
#define SNIQ_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { JNULL, JBOOL, JNUM, JSTR, JARR, JOBJ } jtype;

typedef struct jval jval;
struct jval {
	jtype t;
	double num;
	int b;
	char *str;
	jval **items;
	char **keys;
	size_t n, cap;
};

jval *json_parse(const char *s, size_t len, char *err, size_t errcap);
void json_free(jval *v);
jval *json_obj_get(const jval *o, const char *key);
size_t json_len(const jval *v);
jval *json_at(const jval *v, size_t i);
const char *json_key(const jval *v, size_t i);
long json_int(const jval *v, long def);
const char *json_str(const jval *v);
bool json_bool(const jval *v, bool def);

typedef struct {
	char *buf;
	size_t len, cap;
	bool oom;
} jout;

void jo_init(jout *o);
void jo_free(jout *o);
bool jo_ok(const jout *o);
void jo_raw(jout *o, const char *s, size_t n);
void jo_lit(jout *o, const char *s);
void jo_c(jout *o, char c);
void jo_str(jout *o, const char *s, size_t n);
void jo_key(jout *o, const char *k);
void jo_int(jout *o, long long v);
void jo_bool(jout *o, bool v);

#endif
