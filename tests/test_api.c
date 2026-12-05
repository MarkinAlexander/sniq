#include "api.h"
#include "pktlib.h"
#include "test.h"
#include "util.h"
#include "zapret2/crypto/aes-gcm.h"

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LISTEN "127.0.0.1:18097"

int test_verbose;

static engine e;
static char err[256];

static char *get(const char *method, const char *path, const char *token, int status)
{
	char *body;
	size_t len;
	int st;
	CHECK(api_request(LISTEN, method, path, token, &body, &len, &st, 5));
	CHECK(st == status);
	if (getenv("SNIQ_TEST_VERBOSE"))
		fprintf(stderr, "%s %s -> %d %s\n", method, path, st, body ? body : "");
	CHECK(body && len == strlen(body));
	if (status != 200)
		CHECK(strstr(body, "\"error\""));
	return body;
}

static jval *parse(char *body)
{
	jval *v = json_parse(body, strlen(body), err, sizeof err);
	CHECK(v);
	free(body);
	return v;
}

static size_t items(const char *path, const char *key, const char *first, char *out, size_t cap)
{
	jval *v = parse(get("GET", path, NULL, 200));
	jval *list = json_obj_get(v, key);
	size_t n = json_len(list);
	if (n && first) {
		jval *one = json_at(list, 0);
		const char *text = json_str(one);
		if (!text)
			text = json_str(json_obj_get(one, "name"));
		CHECK(text && !strcmp(text, first));
	}
	if (n && out)
		snprintf(out, cap, "%s", json_str(json_at(list, 0)));
	json_free(v);
	return n;
}

static void put(const char *name, const char *addr, int proto, int origin)
{
	ipaddr a;
	CHECK(addr_parse(&a, addr));
	table_observe(e.tbl, name, strlen(name), &a, proto, origin);
}

static char *events(const char *token)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a;
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_port = htons(18097);
	CHECK(inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) == 1);
	CHECK(connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
	char req[256];
	int n = snprintf(req, sizeof req, "GET /api/v1/events HTTP/1.1\r\nHost: x\r\n%s%s%s\r\n", token ? "Authorization: Bearer " : "", token ? token : "", token ? "\r\n" : "");
	CHECK(send(fd, req, (size_t)n, 0) == n);
	struct timeval tv = { .tv_usec = 700000 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	char *buf = calloc(1, 1 << 20);
	size_t len = 0;
	CHECK(buf);
	for (;;) {
		ssize_t r = recv(fd, buf + len, 65536, 0);
		if (r <= 0)
			break;
		len += (size_t)r;
	}
	close(fd);
	CHECK(len > 0);
	return buf;
}

static int count_lines(const char *text, const char *needle)
{
	int n = 0;
	for (const char *p = text; (p = strstr(p, needle)); p += strlen(needle))
		n++;
	return n;
}

int main(void)
{
	TEST_INIT();
	config c;
	jval *v;
	pktbuf hello, quic, pkt;
	static const uint8_t cid[8] = { 5, 5, 5, 5, 6, 6, 6, 6 };
	config_default(&c);
	strcpy(c.listen, LISTEN);
	CHECK(engine_init(&e, &c, err, sizeof err));
	CHECK(gcm_initialize() == 0);
	pk_client_hello(&hello, "www.example.com", 0);
	pk_flow f = { .family = 4, .src = "192.0.2.1", .dst = "192.0.2.10", .proto = 6, .sport = 40000, .dport = 443, .seq = 1000, .tcp_flags = 0x18, .payload = hello.b, .payload_len = hello.len };
	pk_packet(&pkt, &f);
	engine_input(&e, pkt.b, pkt.len, ETH_P_IP, PACKET_HOST);
	pk_quic_initial(&quic, cid, sizeof cid, "quic.example.net", 0, 1200);
	f.proto = 17;
	f.sport = 50000;
	f.src = "2001:db8::1";
	f.dst = "2001:db8::10";
	f.family = 6;
	f.payload = quic.b;
	f.payload_len = quic.len;
	pk_packet(&pkt, &f);
	engine_input(&e, pkt.b, pkt.len, ETH_P_IPV6, PACKET_OUTGOING);
	engine_defer(&e, now_ms() + 60000);
	put("sub.www.example.com", "192.0.2.11", PROTO_HTTP, ORIGIN_LAN);
	put("plain.example.org", "192.0.2.12", PROTO_HTTP, ORIGIN_LAN);
	api *a = api_start(&e, &c, "br-lan,own", err, sizeof err);
	CHECK(a && !*err);
	char *health = get("GET", "/healthz", NULL, 200);
	CHECK(!strcmp(health, "ok\n"));
	free(health);
	free(get("GET", "/api/v1/nope", NULL, 404));
	free(get("POST", "/api/v1/query?name=x", NULL, 405));
	v = parse(get("GET", "/api/v1/query?name=www.example.com", NULL, 200));
	jval *entries = json_obj_get(v, "entries");
	CHECK(json_len(entries) == 1);
	CHECK(!strcmp(json_str(json_obj_get(json_at(entries, 0), "name")), "www.example.com"));
	jval *addrs = json_obj_get(json_at(entries, 0), "addresses");
	CHECK(json_len(addrs) == 1);
	CHECK(!strcmp(json_str(json_obj_get(json_at(addrs, 0), "ip")), "192.0.2.10") && !strcmp(json_str(json_obj_get(json_at(addrs, 0), "cidr")), "192.0.2.10/32"));
	CHECK(!strcmp(json_str(json_obj_get(json_at(addrs, 0), "origin")), "lan") && json_int(json_obj_get(json_at(addrs, 0), "hits"), 0) == 1);
	CHECK(json_len(json_obj_get(json_at(addrs, 0), "proto")) == 1);
	json_free(v);
	CHECK(items("/api/v1/query?name=example.com", "entries", NULL, NULL, 0) == 0);
	CHECK(items("/api/v1/query?name=example.com&sub=1", "entries", "sub.www.example.com", NULL, 0) == 2);
	CHECK(items("/api/v1/query?name=missing.example", "entries", NULL, NULL, 0) == 0);
	free(get("GET", "/api/v1/query", NULL, 400));
	CHECK(items("/api/v1/ips?name=www.example.com", "ips", "192.0.2.10", NULL, 0) == 1);
	CHECK(items("/api/v1/ips?name=example.com&sub=1&format=cidr", "cidrs", "192.0.2.10/32", NULL, 0) == 2);
	CHECK(items("/api/v1/ips?name=example.com&family=6", "ips", NULL, NULL, 0) == 0);
	CHECK(items("/api/v1/ips?name=example.com&sub=1&proto=http", "ips", NULL, NULL, 0) == 1);
	CHECK(items("/api/v1/ips?any=example.com", "ips", "192.0.2.10", NULL, 0) == 2);
	CHECK(items("/api/v1/dump?any=.org", "entries", "plain.example.org", NULL, 0) == 1);
	CHECK(items("/api/v1/query?any=example.net", "entries", "quic.example.net", NULL, 0) == 1);
	CHECK(items("/api/v1/reverse?ip=192.0.2.10", "names", "www.example.com", NULL, 0) == 1);
	CHECK(items("/api/v1/reverse?ip=192.0.2.99", "names", NULL, NULL, 0) == 0);
	v = parse(get("GET", "/api/v1/reverse?ip=2001:db8::10", NULL, 200));
	CHECK(json_len(json_obj_get(v, "names")) == 1 && !strcmp(json_str(json_obj_get(json_at(json_obj_get(v, "names"), 0), "origin")), "router"));
	json_free(v);
	free(get("GET", "/api/v1/reverse?ip=nope", NULL, 400));
	v = parse(get("GET", "/api/v1/dump?since=0", NULL, 200));
	CHECK(json_bool(json_obj_get(v, "full"), false) && json_len(json_obj_get(v, "entries")) == 4);
	uint64_t seq = (uint64_t)json_int(json_obj_get(v, "seq"), 0);
	uint32_t epoch = (uint32_t)json_int(json_obj_get(v, "epoch"), 0);
	CHECK(seq == 4);
	json_free(v);
	char path[128];
	snprintf(path, sizeof path, "/api/v1/dump?since=%llu&epoch=%u", (unsigned long long)seq, epoch);
	CHECK(items(path, "entries", NULL, NULL, 0) == 0);
	put("new.example", "192.0.2.13", PROTO_HTTP, ORIGIN_LAN);
	CHECK(items(path, "entries", "new.example", NULL, 0) == 1);
	snprintf(path, sizeof path, "/api/v1/dump?since=%llu&epoch=%u&proto=tls", (unsigned long long)seq, epoch);
	CHECK(items(path, "entries", NULL, NULL, 0) == 0);
	CHECK(items("/api/v1/dump?since=0&proto=quic", "entries", "quic.example.net", NULL, 0) == 1);
	CHECK(items("/api/v1/dump?since=0&name=.org", "entries", "plain.example.org", NULL, 0) == 1);
	CHECK(items("/api/v1/dump?since=0&family=4&proto=http", "entries", NULL, NULL, 0) == 3);
	v = parse(get("GET", "/api/v1/stats", NULL, 200));
	CHECK(!strcmp(json_str(json_obj_get(v, "version")), sniq_version));
	CHECK(!strcmp(json_str(json_obj_get(v, "sources")), "br-lan,own"));
	CHECK(json_int(json_obj_get(json_obj_get(v, "table"), "names"), 0) == 5);
	CHECK(json_int(json_obj_get(json_obj_get(v, "table"), "addresses"), 0) == 5);
	CHECK(json_int(json_obj_get(v, "packets"), 0) == 2 && json_int(json_obj_get(v, "transit_duplicates"), 0) == 0);
	json_free(v);
	v = parse(get("GET", "/api/v1/config", NULL, 200));
	CHECK(!strcmp(json_str(json_obj_get(v, "listen")), LISTEN) && json_bool(json_obj_get(v, "own_traffic"), false));
	json_free(v);
	v = parse(get("GET", "/api/v1/version", NULL, 200));
	CHECK(!strcmp(json_str(json_obj_get(v, "version")), sniq_version));
	json_free(v);
	char *text = events(NULL);
	CHECK(!strncmp(text, "HTTP/1.1 200", 11) && strstr(text, "\"type\":\"hello\""));
	CHECK(count_lines(text, "\"type\":\"entry\"") == 5);
	free(text);
	char *cleared = get("POST", "/api/v1/table/clear", NULL, 200);
	CHECK(!strcmp(cleared, "{\"ok\":true}"));
	free(cleared);
	CHECK(items("/api/v1/dump?since=0", "entries", NULL, NULL, 0) == 0);
	snprintf(path, sizeof path, "/api/v1/dump?since=%llu&epoch=%u", (unsigned long long)seq, epoch);
	v = parse(get("GET", path, NULL, 200));
	CHECK(json_bool(json_obj_get(v, "full"), false) && json_len(json_obj_get(v, "entries")) == 0 && json_int(json_obj_get(v, "epoch"), 0) == epoch + 1);
	json_free(v);
	put("after.example", "192.0.2.14", PROTO_TLS, ORIGIN_ROUTER);
	text = events(NULL);
	CHECK(count_lines(text, "\"type\":\"entry\"") == 1 && strstr(text, "\"name\":\"after.example\"") && strstr(text, "\"origin\":\"router\""));
	free(text);
	strcpy(c.token, "secret-token");
	api_update(a, &c, "br0,own");
	free(get("GET", "/api/v1/stats", NULL, 401));
	free(get("GET", "/api/v1/stats", "wrong", 401));
	v = parse(get("GET", "/api/v1/stats", "secret-token", 200));
	CHECK(!strcmp(json_str(json_obj_get(v, "sources")), "br0,own"));
	json_free(v);
	health = get("GET", "/healthz", NULL, 200);
	CHECK(!strcmp(health, "ok\n"));
	free(health);
	text = events("secret-token");
	CHECK(strstr(text, "\"type\":\"hello\""));
	free(text);
	api_stop(a);
	CHECK(!api_request(LISTEN, "GET", "/healthz", NULL, &(char *){ NULL }, &(size_t){ 0 }, &(int){ 0 }, 1));
	api_stop(NULL);
	engine_close(&e);
	return 0;
}
