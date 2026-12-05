#include "bpf.h"
#include "bpf_sim.h"
#include "config.h"
#include "pktlib.h"
#include "test.h"

#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <string.h>

static config cfg;
static pktbuf hello, quic, pkt;
static uint16_t protocol = ETH_P_IP;

static void init(void)
{
	static const uint8_t dcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	config_default(&cfg);
	pk_client_hello(&hello, "bpf.example", 300);
	pk_quic_initial(&quic, dcid, 8, "bpf.example", 1, 1200);
}

static struct sock_fprog prog(int kind, const config *c)
{
	bpf_spec s = { .pkttype = kind ? PACKET_OUTGOING : PACKET_HOST, .skip_mask = kind ? c->skip_mask : 0, .skip_value = kind ? c->skip_mark : 0, .tls = &c->tls, .http = &c->http, .quic = &c->quic };
	return bpf_build(&s);
}

static uint32_t run(struct sock_fprog p, const pktbuf *b, uint32_t pkttype, uint32_t mark)
{
	uint32_t r = bpf_sim(p.filter, p.len, b->b, b->len, pkttype, mark, protocol);
	CHECK(r == 0 || r == 0xffffffffu);
	return r;
}

static void tcp(int family, int dport, size_t payload, int ip_opt)
{
	pk_flow f = { .family = family, .src = family == 4 ? "192.0.2.1" : "2001:db8::1", .dst = family == 4 ? "192.0.2.10" : "2001:db8::10", .proto = 6,
		.sport = 40000, .dport = (uint16_t)dport, .seq = 1000, .tcp_flags = 0x18, .ip_opt = ip_opt, .payload = hello.b, .payload_len = payload };
	pk_packet(&pkt, &f);
}

static void udp(int family, int dport, const uint8_t *payload, size_t len)
{
	pk_flow f = { .family = family, .src = family == 4 ? "192.0.2.1" : "2001:db8::1", .dst = family == 4 ? "192.0.2.10" : "2001:db8::10", .proto = 17,
		.sport = 50000, .dport = (uint16_t)dport, .payload = payload, .payload_len = len };
	pk_packet(&pkt, &f);
}

static void ctl(uint8_t flags)
{
	pk_flow f = { .family = 4, .src = "192.0.2.1", .dst = "192.0.2.10", .proto = 6, .sport = 40000, .dport = 443, .seq = 999, .tcp_flags = flags, .payload = hello.b, .payload_len = 0 };
	pk_packet(&pkt, &f);
}

// тег VLAN в буфере AF_PACKET идёт без TPID: TCI, внутренний ethertype, IP
static void tag(uint16_t inner)
{
	memmove(pkt.b + 4, pkt.b, pkt.len);
	pkt.b[0] = 0;
	pkt.b[1] = 100;
	pkt.b[2] = (uint8_t)(inner >> 8);
	pkt.b[3] = (uint8_t)inner;
	pkt.len += 4;
	protocol = 0x8100;
}

int main(void)
{
	init();
	char err[128];
	struct sock_fprog lan = prog(0, &cfg), out = prog(1, &cfg);
	CHECK(lan.filter && lan.len > 10 && lan.len < 4096);
	tcp(4, 443, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	CHECK(run(lan, &pkt, PACKET_OUTGOING, 0) == 0);
	CHECK(run(lan, &pkt, PACKET_MULTICAST, 0) == 0);
	CHECK(run(lan, &pkt, PACKET_OTHERHOST, 0) == 0);
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0));
	CHECK(run(out, &pkt, PACKET_HOST, 0) == 0);
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0x40000000) == 0);
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0x4d616797) == 0);
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0x20000000));
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0xffffffff) == 0);
	tcp(4, 443, 0, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0) == 0);
	ctl(0x02);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0));
	ctl(0x12);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	ctl(0x10);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	ctl(0x00);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	// набивка кадра до 60 байт не считается полезной нагрузкой
	ctl(0x02);
	memset(pkt.b + pkt.len, 0, 60 - pkt.len);
	pkt.len = 60;
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	ctl(0x10);
	memset(pkt.b + pkt.len, 0, 60 - pkt.len);
	pkt.len = 60;
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	tcp(4, 80, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	tcp(4, 8443, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	// кадр с тегом VLAN на мосту без VLAN-фильтрации
	tcp(4, 443, hello.len, 0);
	tag(ETH_P_IP);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	tcp(6, 443, hello.len, 0);
	tag(ETH_P_IPV6);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	udp(6, 443, quic.b, quic.len);
	tag(ETH_P_IPV6);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	udp(4, 53, quic.b, quic.len);
	tag(ETH_P_IP);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	// те же байты, но ethertype не VLAN: на IP не похоже
	protocol = ETH_P_IP;
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	// чужой TPID остаётся в кадре целиком, такие кадры не разбираем
	tcp(4, 443, hello.len, 0);
	tag(ETH_P_IP);
	protocol = 0x9100;
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	// QinQ: внешний тег 802.1ad, внутри 802.1Q
	memmove(pkt.b + 4, pkt.b, pkt.len);
	pkt.b[0] = 0;
	pkt.b[1] = 200;
	pkt.b[2] = 0x81;
	pkt.b[3] = 0x00;
	pkt.len += 4;
	protocol = 0x88a8;
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	// под тегом не IP
	tcp(4, 443, hello.len, 0);
	tag(ETH_P_IP);
	pkt.b[4] = 0x30;
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	protocol = ETH_P_IP;
	tcp(4, 443, hello.len, 4);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	// новые ядра снимают тег сами, ethertype приходит битый
	tcp(4, 443, hello.len, 0);
	protocol = 0x0229;
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	protocol = 0x8100;
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	protocol = ETH_P_IP;
	tcp(6, 443, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	tcp(6, 80, 0, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	tcp(6, 443, 0, 0);
	memset(pkt.b + pkt.len, 0, 20);
	pkt.len += 20;
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	udp(4, 443, quic.b, quic.len);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	CHECK(run(out, &pkt, PACKET_OUTGOING, 0));
	udp(4, 443, quic.b, 100);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	udp(4, 8443, quic.b, quic.len);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	udp(4, 53, quic.b, quic.len);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	udp(6, 443, quic.b, quic.len);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	uint8_t *variant = malloc(quic.len);
	CHECK(variant);
	memcpy(variant, quic.b, quic.len);
	variant[0] &= 0x7f;
	udp(4, 443, variant, quic.len);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	memcpy(variant, quic.b, quic.len);
	memset(variant + 1, 0, 4);
	udp(4, 443, variant, quic.len);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	memcpy(variant, quic.b, quic.len);
	variant[0] = 0xd0;
	udp(4, 443, variant, quic.len);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	free(variant);
	int families[] = { 4, 6 };
	for (size_t fi = 0; fi < 2; fi++) {
		int family = families[fi];
		tcp(family, 443, hello.len, 0);
		for (size_t cut = 0; cut < pkt.len; cut += 3) {
			pktbuf part;
			part.len = cut;
			memcpy(part.b, pkt.b, cut);
			CHECK(run(lan, &part, PACKET_HOST, 0) == 0);
		}
	}
	CHECK(parse_portset(&cfg.tls, "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32", err, sizeof err));
	cfg.http.n = 0;
	bpf_free(lan);
	lan = prog(0, &cfg);
	tcp(4, 32, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	tcp(4, 1, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0));
	tcp(4, 33, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	tcp(4, 80, hello.len, 0);
	CHECK(run(lan, &pkt, PACKET_HOST, 0) == 0);
	bpf_free(lan);
	bpf_free(out);
	return 0;
}
