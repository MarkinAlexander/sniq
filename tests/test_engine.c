#include "engine.h"
#include "pktlib.h"
#include "test.h"
#include "util.h"
#include "zapret2/crypto/aes-gcm.h"

#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <string.h>

int test_verbose;
static engine e;
static char err[256];
static pktbuf hello, req, quic, pkt;
static const uint8_t cid_a[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, cid_b[8] = { 8, 7, 6, 5, 4, 3, 2, 1 };
static uint8_t cid_new[20];

static size_t cid_make(unsigned fill, size_t len)
{
	for (size_t i = 0; i < len; i++)
		cid_new[i] = (uint8_t)(fill + i * 3);
	return len;
}

static void open_engine(void)
{
	config c;
	config_default(&c);
	CHECK(engine_init(&e, &c, err, sizeof err));
	CHECK(locals_refresh(e.local_addrs, err, sizeof err));
}

static size_t found(const char *name, int *proto, int *origin, uint32_t *hits, char *addr)
{
	tsnap s;
	tfilter f = { 0 };
	CHECK(table_query(e.tbl, &s, name, strlen(name), &f));
	size_t n = s.n;
	if (n) {
		if (proto)
			*proto = s.v[0]->proto;
		if (origin)
			*origin = s.v[0]->origin;
		if (hits)
			*hits = s.v[0]->hits;
		if (addr)
			addr_format(&s.v[0]->addr, addr, ADDR_STR_LEN);
	}
	table_snap_free(&s);
	return n;
}

static void feed(const pk_flow *f, int pkttype, uint16_t protocol)
{
	pk_packet(&pkt, f);
	engine_input(&e, pkt.b, pkt.len, protocol, pkttype);
}

static void tcp_send(const uint8_t *payload, size_t len, uint32_t seq, const char *dst, uint16_t dport, uint16_t sport, int pkttype)
{
	pk_flow f = { .family = 4, .src = pkttype == PACKET_OUTGOING ? "198.51.100.1" : "192.0.2.1", .dst = dst, .proto = 6, .sport = sport, .dport = dport, .seq = seq, .tcp_flags = 0x18, .payload = payload, .payload_len = len };
	feed(&f, pkttype, ETH_P_IP);
}

static void udp_send(const uint8_t *payload, size_t len, uint16_t sport, int pkttype)
{
	pk_flow f = { .family = 4, .src = pkttype == PACKET_OUTGOING ? "198.51.100.1" : "192.0.2.1", .dst = "192.0.2.20", .proto = 17, .sport = sport, .dport = 443, .payload = payload, .payload_len = len };
	feed(&f, pkttype, ETH_P_IP);
}

static void tcp_ctl(uint16_t sport, uint8_t flags, uint32_t seq, const char *dst)
{
	pk_flow f = { .family = 4, .src = "192.0.2.1", .dst = dst, .proto = 6, .sport = sport, .dport = 443, .seq = seq, .tcp_flags = flags, .payload = hello.b, .payload_len = 0 };
	feed(&f, PACKET_HOST, ETH_P_IP);
}

// отложенные исходящие разбираются вне очереди
static void flush_out(void)
{
	engine_defer(&e, now_ms() + 60000);
}

static void fuzz_tls(size_t cut, int flip)
{
	SAY("fuzz_tls cut %zu flip %d", cut, flip);
	open_engine();
	pk_client_hello(&hello, "fuzz.example.com", 100);
	uint8_t *copy = malloc(cut ? cut : 1);
	CHECK(copy);
	memcpy(copy, hello.b, cut);
	if (flip && cut > 95)
		copy[95] ^= 0x01;
	tcp_send(copy, cut, 1000, "192.0.2.10", 443, 49000, PACKET_HOST);
	CHECK(found("fuzz.example.com", NULL, NULL, NULL, NULL) == (size_t)(!flip && cut >= 109));
	CHECK(found("fu{z.example.com", NULL, NULL, NULL, NULL) == (size_t)(flip && cut >= 109));
	free(copy);
	engine_close(&e);
}

static void fuzz_quic(size_t cut, int flip)
{
	open_engine();
	pk_quic_initial(&quic, cid_a, sizeof cid_a, "fuzzquic.example.net", 7, 1200);
	uint8_t *copy = malloc(cut ? cut : 1);
	CHECK(copy);
	memcpy(copy, quic.b, cut);
	if (flip && cut > 9)
		copy[9] ^= 0x80;
	udp_send(copy, cut, 50000, PACKET_HOST);
	CHECK(found("fuzzquic.example.net", NULL, NULL, NULL, NULL) == 0);
	free(copy);
	engine_close(&e);
}

int main(void)
{
	TEST_INIT();
	int proto = 0, origin = 0;
	uint32_t hits = 0;
	char addr[ADDR_STR_LEN];
	open_engine();
	CHECK(gcm_initialize() == 0 && engine_memory(&e) > 0);
	pk_client_hello(&hello, "one.example.com", 0);
	tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 443, 40000, PACKET_HOST);
	CHECK(found("one.example.com", &proto, &origin, &hits, addr) == 1 && proto == PROTO_TLS && origin == ORIGIN_LAN && hits == 1 && !strcmp(addr, "192.0.2.10"));
	CHECK(e.observations == 1 && e.logged == 1 && e.pkts == 1);
	for (int i = 0; i < 10; i++) {
		tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 443, 40000, PACKET_HOST);
		tcp_send(hello.b, hello.len, 2000 + (uint32_t)i, "192.0.2.10", 443, (uint16_t)(40001 + i), PACKET_HOST);
	}
	CHECK(e.observations == 11 && e.logged == 1);
	CHECK(found("one.example.com", &proto, &origin, &hits, NULL) == 1 && hits == 11);
	pk_client_hello(&hello, "split.example.com", 200);
	CHECK(hello.len == 314);
	tcp_send(hello.b + 60, 60, 1060, "192.0.2.11", 443, 41000, PACKET_HOST);
	tcp_send(hello.b + 120, hello.len - 120, 1120, "192.0.2.11", 443, 41000, PACKET_HOST);
	CHECK(found("split.example.com", NULL, NULL, NULL, NULL) == 0);
	tcp_send(hello.b, 60, 1000, "192.0.2.11", 443, 41000, PACKET_HOST);
	CHECK(found("split.example.com", &proto, &origin, &hits, addr) == 1 && proto == PROTO_TLS && !strcmp(addr, "192.0.2.11"));
	CHECK(found("split.example.org", NULL, NULL, NULL, NULL) == 0);
	pk_client_hello(&hello, "anchored-with-long-name.example.com", 100);
	tcp_ctl(49500, 0x02, 499, "192.0.2.14");
	tcp_send(hello.b + 60, 60, 560, "192.0.2.14", 443, 49500, PACKET_HOST);
	tcp_send(hello.b + 60, 60, 450, "192.0.2.14", 443, 49500, PACKET_HOST);
	CHECK(found("anchored-with-long-name.example.com", NULL, NULL, NULL, NULL) == 0);
	tcp_send(hello.b, 60, 500, "192.0.2.14", 443, 49500, PACKET_HOST);
	CHECK(found("anchored-with-long-name.example.com", NULL, NULL, NULL, NULL) == 0);
	tcp_send(hello.b + 120, hello.len - 120, 620, "192.0.2.14", 443, 49500, PACKET_HOST);
	CHECK(found("anchored-with-long-name.example.com", &proto, &origin, &hits, addr) == 1 && !strcmp(addr, "192.0.2.14"));
	pk_http_request(&req, "plain.example.org", "/");
	tcp_send(req.b, req.len, 1000, "192.0.2.12", 80, 42000, PACKET_HOST);
	CHECK(found("plain.example.org", &proto, &origin, &hits, NULL) == 1 && proto == PROTO_HTTP && origin == ORIGIN_LAN);
	pk_http_request(&req, "cut.example.net", "/");
	tcp_send(req.b, 66, 1000, "192.0.2.13", 80, 43000, PACKET_HOST);
	CHECK(found("cut.example.net", NULL, NULL, NULL, NULL) == 0 && found("cut.ex", NULL, NULL, NULL, NULL) == 0);
	tcp_send(req.b + 66, req.len - 66, 1066, "192.0.2.13", 80, 43000, PACKET_HOST);
	CHECK(found("cut.example.net", &proto, &origin, &hits, NULL) == 1 && proto == PROTO_HTTP);
	pk_client_hello(&hello, "router.example.com", 0);
	tcp_send(hello.b, hello.len, 7000, "192.0.2.10", 443, 44000, PACKET_OUTGOING);
	flush_out();
	CHECK(found("router.example.com", &proto, &origin, &hits, NULL) == 1 && origin == ORIGIN_ROUTER);
	tcp_send(hello.b, hello.len, 7100, "192.0.2.10", 443, 44001, PACKET_HOST);
	CHECK(found("router.example.com", &proto, &origin, &hits, NULL) == 1 && origin == ORIGIN_BOTH);
	pk_client_hello(&hello, "transit.example.com", 0);
	tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 443, 45000, PACKET_HOST);
	tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 443, 45000, PACKET_OUTGOING);
	tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 443, 45001, PACKET_OUTGOING);
	CHECK(e.dups == 2);
	CHECK(found("transit.example.com", &proto, &origin, &hits, NULL) == 1 && origin == ORIGIN_LAN && hits == 1);
	pk_quic_initial(&quic, cid_a, sizeof cid_a, "quic.example.net", 0, 1200);
	udp_send(quic.b, quic.len, 50000, PACKET_HOST);
	CHECK(found("quic.example.net", &proto, &origin, &hits, addr) == 1 && proto == PROTO_QUIC && origin == ORIGIN_LAN && !strcmp(addr, "192.0.2.20"));
	udp_send(quic.b, quic.len, 50000, PACKET_HOST);
	udp_send(quic.b, quic.len, 50001, PACKET_OUTGOING);
	CHECK(e.quic_skip == 1 && e.dups == 3);
	CHECK(found("quic.example.net", &proto, &origin, &hits, NULL) == 1 && hits == 1 && origin == ORIGIN_LAN);
	pk_quic_initial(&quic, cid_b, sizeof cid_b, "ownquic.example.net", 3, 1200);
	udp_send(quic.b, quic.len, 50002, PACKET_OUTGOING);
	flush_out();
	CHECK(found("ownquic.example.net", &proto, &origin, &hits, NULL) == 1 && proto == PROTO_QUIC && origin == ORIGIN_ROUTER);
	pktbuf a, b, both;
	pk_quic_initial(&a, cid_new, cid_make(0x10, 8), "first.example.net", 0, 1200);
	pk_quic_initial(&b, cid_new, cid_make(0x20, 12), "second.example.net", 0, 1200);
	memcpy(both.b, a.b, a.len);
	memcpy(both.b + a.len, b.b, b.len);
	both.len = a.len + b.len;
	udp_send(both.b, both.len, 50003, PACKET_HOST);
	CHECK(found("first.example.net", NULL, NULL, NULL, NULL) == 1 && found("second.example.net", NULL, NULL, NULL, NULL) == 1);
	uint8_t hs[4100];
	size_t hl = pk_handshake(hs, "twoparts.example.net");
	pk_quic_crypto(&a, cid_new, cid_make(0x30, 10), hs, 100, 0, 0, 1200);
	pk_quic_crypto(&b, cid_new, cid_make(0x30, 10), hs + 100, hl - 100, 100, 1, 1200);
	udp_send(a.b, a.len, 50004, PACKET_HOST);
	CHECK(found("twoparts.example.net", NULL, NULL, NULL, NULL) == 0);
	udp_send(b.b, b.len, 50004, PACKET_HOST);
	CHECK(found("twoparts.example.net", &proto, &origin, &hits, NULL) == 1 && proto == PROTO_QUIC);
	pk_quic_initial(&b, cid_new, cid_make(0x40, 20), "v6.example.net", 0, 1200);
	pk_flow f6 = { .family = 6, .src = "2001:db8::1", .dst = "2001:db8::20", .proto = 17, .sport = 50000, .dport = 443, .payload = b.b, .payload_len = b.len };
	feed(&f6, PACKET_HOST, ETH_P_IPV6);
	CHECK(found("v6.example.net", &proto, &origin, &hits, addr) == 1 && !strcmp(addr, "2001:db8::20"));
	pk_client_hello(&hello, "six.example.com", 0);
	f6.proto = 6;
	f6.sport = 46000;
	f6.seq = 1000;
	f6.tcp_flags = 0x18;
	f6.dst = "2001:db8::21";
	f6.payload = hello.b;
	f6.payload_len = hello.len;
	feed(&f6, PACKET_HOST, ETH_P_IPV6);
	CHECK(found("six.example.com", &proto, &origin, &hits, addr) == 1 && !strcmp(addr, "2001:db8::21"));
	pk_client_hello(&hello, "vlan.example.com", 0);
	pk_flow fv = { .family = 4, .src = "192.0.2.1", .dst = "192.0.2.15", .proto = 6, .sport = 45500, .dport = 443, .seq = 1000, .tcp_flags = 0x18, .payload = hello.b, .payload_len = hello.len };
	pk_packet(&pkt, &fv);
	memmove(pkt.b + 4, pkt.b, pkt.len);
	pkt.b[0] = 0;
	pkt.b[1] = 100;
	pkt.b[2] = 0x08;
	pkt.b[3] = 0x00;
	pkt.len += 4;
	engine_input(&e, pkt.b, pkt.len, 0x8100, PACKET_HOST);
	CHECK(found("vlan.example.com", &proto, &origin, &hits, addr) == 1 && !strcmp(addr, "192.0.2.15"));
	engine_input(&e, pkt.b, pkt.len, ETH_P_IP, PACKET_HOST);
	CHECK(found("vlan.example.com", NULL, NULL, &hits, NULL) == 1 && hits == 1);
	// новые ядра снимают тег сами, ethertype приходит битый
	pk_client_hello(&hello, "vlan-new.example.com", 0);
	fv.sport = 45501;
	fv.payload = hello.b;
	fv.payload_len = hello.len;
	pk_packet(&pkt, &fv);
	engine_input(&e, pkt.b, pkt.len, 0x0229, PACKET_HOST);
	CHECK(found("vlan-new.example.com", NULL, NULL, NULL, NULL) == 1);
	pk_client_hello(&hello, "otherport.example.com", 0);
	tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 8443, 47000, PACKET_HOST);
	tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 80, 47001, PACKET_HOST);
	CHECK(found("otherport.example.com", NULL, NULL, NULL, NULL) == 0);
	pk_client_hello(&hello, "self.example.com", 0);
	tcp_send(hello.b, hello.len, 1000, "127.0.0.1", 443, 48000, PACKET_HOST);
	CHECK(e.local_dst == 1 && found("self.example.com", NULL, NULL, NULL, NULL) == 0);
	config c;
	config_default(&c);
	c.capture_local_dst = true;
	engine_config(&e, &c);
	tcp_send(hello.b, hello.len, 1000, "127.0.0.1", 443, 48001, PACKET_OUTGOING);
	flush_out();
	CHECK(found("self.example.com", NULL, NULL, NULL, NULL) == 1);
	char long_name[300];
	memset(long_name, 'a', sizeof long_name - 1);
	long_name[sizeof long_name - 1] = 0;
	pk_client_hello(&hello, long_name, 0);
	tcp_send(hello.b, hello.len, 1000, "192.0.2.10", 443, 49000, PACKET_HOST);
	CHECK(found(long_name, NULL, NULL, NULL, NULL) == 0);
	uint8_t junk[600];
	for (size_t i = 0; i < sizeof junk; i++)
		junk[i] = (uint8_t)(i * 31 + 7);
	for (int i = 0; i < 50; i++) {
		tcp_ctl((uint16_t)(49001 + i), 0x02, 999, "192.0.2.10");
		tcp_send(junk, sizeof junk, 1000, "192.0.2.10", 443, (uint16_t)(49001 + i), PACKET_HOST);
	}
	CHECK(e.flow_dead == 50);
	// без SYN начало потока неизвестно, мусор не приговаривается
	for (int i = 0; i < 5; i++)
		tcp_send(junk, sizeof junk, 1000, "192.0.2.10", 443, (uint16_t)(60000 + i), PACKET_HOST);
	CHECK(e.flow_dead == 50);
	engine_tick(&e, now_ms());
	engine_close(&e);
	pk_client_hello(&hello, "fuzz.example.com", 100);
	for (size_t cut = 0; cut <= hello.len; cut++)
		for (int flip = 0; flip < 2; flip++)
			fuzz_tls(cut, flip);
	for (size_t cut = 0; cut <= 300; cut++)
		for (int flip = 0; flip < 2; flip++)
			fuzz_quic(cut, flip);
	pk_quic_initial(&quic, cid_a, sizeof cid_a, "fuzzquic.example.net", 7, 1200);
	for (size_t i = 0; i < 300; i++)
		for (int bit = 0; bit < 8; bit++) {
			uint8_t *copy = malloc(quic.len);
			CHECK(copy);
			memcpy(copy, quic.b, quic.len);
			copy[i] ^= (uint8_t)(1 << bit);
			open_engine();
			udp_send(copy, quic.len, 50000, PACKET_HOST);
			CHECK(found("fuzzquic.example.net", NULL, NULL, NULL, NULL) == 0);
			engine_close(&e);
			free(copy);
		}
	return 0;
}
