#include "json.h"
#include "test.h"

int test_verbose;

static jval *parse(const char *s)
{
	char err[128] = "";
	jval *v = json_parse(s, strlen(s), err, sizeof err);
	if (!v)
		fprintf(stderr, "parse failed: %s (%s)\n", err, s);
	CHECK(v);
	return v;
}

static void bad(const char *s)
{
	char err[128] = "";
	jval *v = json_parse(s, strlen(s), err, sizeof err);
	CHECK(!v);
	CHECK(*err);
}

int main(void)
{
	TEST_INIT();
	const char *doc = "{\"a\":1,\"b\":[true,false,null,\"x\\n\\u00e9\"],\"c\":{\"d\":-12.5e2},\"e\":\"\\ud83d\\ude00\",\"f\":1.5,\"g\":9007199254740993}";
	jval *r = parse(doc);
	CHECK(r->t == JOBJ && json_len(r) == 6);
	CHECK(json_int(json_obj_get(r, "a"), 0) == 1);
	CHECK(json_int(json_obj_get(r, "f"), 0) == 0);
	CHECK(json_int(json_obj_get(r, "f"), 7) == 7);
	CHECK(json_int(json_obj_get(r, "zz"), 7) == 7);
	jval *b = json_obj_get(r, "b");
	CHECK(json_len(b) == 4 && json_at(b, 0)->t == JBOOL && json_at(b, 0)->b == 1 && json_at(b, 1)->b == 0 && json_at(b, 2)->t == JNULL);
	CHECK(!strcmp(json_str(json_at(b, 3)), "x\n\xc3\xa9"));
	CHECK(!strcmp(json_str(json_obj_get(r, "e")), "\xf0\x9f\x98\x80"));
	CHECK(!strcmp(json_key(r, 1), "b"));
	CHECK(!strcmp(json_key(r, 3), "e") && !strcmp(json_key(r, 5), "g"));
	CHECK(json_int(json_obj_get(json_obj_get(r, "c"), "d"), 0) == -1250);
	CHECK(json_obj_get(r, "zz") == NULL && json_at(r, 99) == NULL && json_len(NULL) == 0);
	jout o;
	jo_init(&o);
	jo_lit(&o, "{\"s\":");
	jo_str(&o, "a\"b\\\x01\xff\xc3\xa9", 8);
	jo_lit(&o, ",\"n\":");
	jo_int(&o, -42);
	jo_lit(&o, ",\"b\":");
	jo_bool(&o, false);
	jo_c(&o, ',');
	jo_key(&o, "k\"y");
	jo_int(&o, 5);
	jo_c(&o, '}');
	CHECK(jo_ok(&o));
	jval *w = parse(o.buf);
	CHECK(!strcmp(json_str(json_obj_get(w, "s")), "a\"b\\\x01\xc3\xbf\xc3\xa9"));
	CHECK(json_int(json_obj_get(w, "n"), 0) == -42 && json_bool(json_obj_get(w, "b"), true) == false && json_int(json_obj_get(w, "k\"y"), 0) == 5);
	json_free(w);
	jo_free(&o);
	json_free(r);
	bad("");
	bad("{");
	bad("[1,]");
	bad("{\"a\":}");
	bad("nul");
	bad("1e");
	bad("\"\\x\"");
	bad("{\"a\":1\"b\":2}");
	bad("{'a':1}");
	bad("1 2");
	size_t n = strlen(doc);
	(void)0;
	for (size_t cut = 0; cut <= n; cut++) {
		char *p = malloc(cut + 1);
		CHECK(p);
		memcpy(p, doc, cut);
		p[cut] = 0;
		char err[128] = "";
		jval *v = json_parse(p, cut, err, sizeof err);
		CHECK(v || *err);
		json_free(v);
		free(p);
	}
	char err[128] = "";
	for (size_t i = 0; i < n; i++) {
		char *p = strdup(doc);
		CHECK(p);
		p[i] ^= 0x20;
		json_free(json_parse(p, n, err, sizeof err));
		free(p);
	}
	return 0;
}
