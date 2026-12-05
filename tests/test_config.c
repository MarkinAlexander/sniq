#include "config.h"
#include "test.h"

#include <stdarg.h>
#include <string.h>

int test_verbose;

static void apply(config *c, const char *doc, bool ok)
{
	char err[256] = "";
	jval *root = json_parse(doc, strlen(doc), err, sizeof err);
	if (!root) {
		CHECK(!ok);
		return;
	}
	bool r = config_apply_json(c, root, err, sizeof err);
	if (r != ok)
		fprintf(stderr, "apply(%s) = %d: %s\n", doc, r, err);
	CHECK(r == ok);
	CHECK(ok || *err);
	json_free(root);
}

static bool ports(const portset *ps, int n, ...)
{
	if (ps->n != n)
		return false;
	va_list ap;
	va_start(ap, n);
	for (int i = 0; i < n; i++)
		if (ps->v[i] != (uint16_t)va_arg(ap, int)) {
			va_end(ap);
			return false;
		}
	va_end(ap);
	return true;
}

int main(void)
{
	TEST_INIT();
	char err[256] = "";
	config a, b;
	config_default(&a);
	CHECK(!strcmp(a.listen, "127.0.0.1:8096") && ports(&a.tls, 1, 443) && ports(&a.quic, 1, 443) && ports(&a.http, 1, 80));
	CHECK(a.own_traffic && a.skip_mark == 0x40000000 && a.skip_mask == 0x40000000 && !a.capture_local_dst && !a.allow_remote);
	CHECK(config_validate(&a, err, sizeof err));
	CHECK(!config_load_file(&a, "/nonexistent/sniq.json", err, sizeof err) && *err);
	apply(&a, "{\"listen\":\"127.0.0.1:9000\",\"interfaces\":[\"br-lan\",\"br0\",\"br-lan\"],\"own_traffic\":false,\"skip_mark\":\"0x1234/0xffff\","
		"\"ports\":{\"tls\":[443,8443,9443],\"quic\":443,\"http\":[]},\"table\":{\"max_names\":100,\"max_entries\":200,\"max_addresses_per_name\":4,\"ttl\":60,\"refresh\":5},"
		"\"capture_local_dst\":true,\"allow_remote\":true,\"state_file\":\"/tmp/sniq-state\",\"token\":\"abc\"}", true);
	CHECK(!strcmp(a.listen, "127.0.0.1:9000") && a.n_interfaces == 2 && !strcmp(a.interfaces[0], "br-lan") && !strcmp(a.interfaces[1], "br0"));
	CHECK(!a.own_traffic && a.skip_mark == 0x1234 && a.skip_mask == 0xffff);
	CHECK(ports(&a.tls, 3, 443, 8443, 9443) && ports(&a.quic, 1, 443) && ports(&a.http, 0));
	CHECK(a.max_names == 100 && a.max_entries == 200 && a.max_addr_per_name == 4 && a.ttl == 60 && a.refresh == 5);
	CHECK(a.capture_local_dst && a.allow_remote && !strcmp(a.state_file, "/tmp/sniq-state") && !strcmp(a.token, "abc"));
	CHECK(config_validate(&a, err, sizeof err));
	jout o;
	jo_init(&o);
	config_json(&a, &o);
	config_default(&b);
	apply(&b, o.buf ? o.buf : "{}", true);
	CHECK(!strcmp(b.listen, a.listen) && b.n_interfaces == 2 && !strcmp(b.interfaces[1], "br0") && b.skip_mark == 0x1234 && b.skip_mask == 0xffff);
	CHECK(ports(&b.tls, 3, 443, 8443, 9443) && ports(&b.http, 0) && b.ttl == 60 && b.max_addr_per_name == 4);
	jo_free(&o);
	apply(&b, "{\"skip_mark\":5}", true);
	CHECK(b.skip_mark == 5 && b.skip_mask == 0xffffffffu);
	apply(&b, "{\"skip_mark\":null}", true);
	CHECK(!b.skip_mark && !b.skip_mask);
	apply(&b, "{\"skip_mark\":\"99\"}", true);
	CHECK(b.skip_mark == 99 && b.skip_mask == 0xffffffffu);
	apply(&b, "{\"ports\":{\"tls\":\"443, 8443 ,8080\",\"http\":null}}", true);
	CHECK(ports(&b.tls, 3, 443, 8443, 8080) && ports(&b.http, 0));
	apply(&b, "[]", false);
	apply(&b, "{\"listen\":\"x\"}", false);
	apply(&b, "{\"interfaces\":\"br0\"}", false);
	apply(&b, "{\"interfaces\":[\"\"]}", false);
	apply(&b, "{\"interfaces\":[1]}", false);
	apply(&b, "{\"interfaces\":[\"br0\",\"none\"]}", true);
	CHECK(b.lan_off && b.n_interfaces == 0);
	apply(&b, "{\"interfaces\":[\"br0\"]}", true);
	CHECK(!b.lan_off && b.n_interfaces == 1);
	apply(&b, "{\"interfaces\":null}", true);
	CHECK(!b.lan_off && b.n_interfaces == 0);
	apply(&b, "{\"skip_mark\":\"zz\"}", false);
	apply(&b, "{\"skip_mark\":true}", false);
	apply(&b, "{\"ports\":{\"tls\":[0]}}", false);
	apply(&b, "{\"ports\":{\"tls\":[70000]}}", false);
	apply(&b, "{\"ports\":{\"tls\":[443,443]}}", false);
	apply(&b, "{\"ports\":{\"tls\":\"abc\"}}", false);
	apply(&b, "{\"ports\":{\"tls\":{}}}", false);
	apply(&b, "{\"state_file\":123}", false);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_release(&b);
	config_default(&b);
	CHECK(parse_portset(&b.tls, "443, 8443 ,8080", err, sizeof err) && ports(&b.tls, 3, 443, 8443, 8080));
	CHECK(!parse_portset(&b.tls, "0", err, sizeof err) && !parse_portset(&b.tls, "443,443", err, sizeof err));
	CHECK(!parse_portset(&b.tls, "", err, sizeof err) && !parse_portset(&b.tls, "443x", err, sizeof err));
	CHECK(!parse_portset(&b.tls, "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33", err, sizeof err));
	CHECK(parse_portset(&b.tls, "0x1bb,8443", err, sizeof err) && ports(&b.tls, 2, 443, 8443));
	char host[64];
	uint16_t port;
	CHECK(split_hostport("127.0.0.1:8096", host, sizeof host, &port) && !strcmp(host, "127.0.0.1") && port == 8096);
	CHECK(split_hostport("[::1]:80", host, sizeof host, &port) && !strcmp(host, "::1") && port == 80);
	CHECK(split_hostport(":9000", host, sizeof host, &port) && !*host);
	CHECK(!split_hostport("[::1]", host, sizeof host, &port) && !split_hostport("host", host, sizeof host, &port));
	CHECK(!split_hostport(":99999", host, sizeof host, &port) && !split_hostport(":", host, sizeof host, &port));
	config_default(&b);
	strcpy(b.listen, "0.0.0.0:8096");
	CHECK(!config_validate(&b, err, sizeof err) && *err);
	b.allow_remote = true;
	CHECK(config_validate(&b, err, sizeof err));
	strcpy(b.listen, "[::1]:8096");
	CHECK(config_validate(&b, err, sizeof err));
	strcpy(b.listen, "nohost:1");
	CHECK(!config_validate(&b, err, sizeof err));
	config_default(&b);
	b.max_names = 4;
	CHECK(!config_validate(&b, err, sizeof err));
	config_default(&b);
	b.http.n = b.tls.n = b.quic.n = 0;
	CHECK(!config_validate(&b, err, sizeof err));
	config_release(&a);
	config_release(&b);
	return 0;
}
