#include "packet.h"
#include "pktlib.h"
#include "test.h"

#include <linux/if_ether.h>
#include <string.h>

static void same(const packet *p, const pktbuf *src)
{
	CHECK(p->payload_len == src->len && !memcmp(p->payload, src->b, src->len));
}

int main(void)
{
	pktbuf hello, quic, pkt;
	packet p;
	static const uint8_t dcid[8] = { 8, 7, 6, 5, 4, 3, 2, 1 };
	pk_client_hello(&hello, "packet.example", 0);
	pk_quic_initial(&quic, dcid, 8, "packet.example", 9, 1200);
	pk_flow f = { .family = 4, .src = "192.0.2.1", .dst = "192.0.2.10", .proto = 6, .sport = 40000, .dport = 443, .seq = 1000, .tcp_flags = 0x18, .payload = hello.b, .payload_len = hello.len };
	pk_packet(&pkt, &f);
	CHECK(pkt.len == 40 + hello.len);
	CHECK(packet_parse(&p, pkt.b, pkt.len, ETH_P_IP));
	CHECK(p.family == 4 && p.proto == 6 && p.sport == 40000 && p.dport == 443 && p.tcp_seq == 1000 && (p.tcp_flags & 0x18) == 0x18);
	same(&p, &hello);
	char text[ADDR_STR_LEN];
	addr_format(&p.src, text, sizeof text);
	CHECK(!strcmp(text, "192.0.2.1"));
	addr_format(&p.dst, text, sizeof text);
	CHECK(!strcmp(text, "192.0.2.10"));
	f.ip_opt = 4;
	pk_packet(&pkt, &f);
	CHECK(pkt.len == 44 + hello.len && packet_parse(&p, pkt.b, pkt.len, ETH_P_IP));
	same(&p, &hello);
	f.ip_opt = 3;
	pk_packet(&pkt, &f);
	CHECK(pkt.len == 40 + hello.len && packet_parse(&p, pkt.b, pkt.len, ETH_P_IP));
	same(&p, &hello);
	f.ip_opt = 0;
	f.frag_off = 100;
	pk_packet(&pkt, &f);
	CHECK(!packet_parse(&p, pkt.b, pkt.len, ETH_P_IP));
	f.frag_off = 0x2000;
	pk_packet(&pkt, &f);
	CHECK(packet_parse(&p, pkt.b, pkt.len, ETH_P_IP));
	same(&p, &hello);
	f.family = 6;
	f.src = "2001:db8::1";
	f.dst = "2001:db8::10";
	pk_packet(&pkt, &f);
	CHECK(pkt.len == 60 + hello.len && packet_parse(&p, pkt.b, pkt.len, ETH_P_IPV6));
	CHECK(p.family == 6 && p.dport == 443 && !addr_is_private(&p.src) && !addr_is_private(&p.dst));
	same(&p, &hello);
	f.proto = 17;
	f.sport = 50000;
	f.payload = quic.b;
	f.payload_len = quic.len;
	pk_packet(&pkt, &f);
	CHECK(packet_parse(&p, pkt.b, pkt.len, ETH_P_IPV6) && p.proto == 17 && p.dport == 443);
	same(&p, &quic);
	f.family = 4;
	f.src = "192.0.2.1";
	f.dst = "192.0.2.10";
	pk_packet(&pkt, &f);
	CHECK(packet_parse(&p, pkt.b, pkt.len, ETH_P_IP) && p.proto == 17);
	same(&p, &quic);
	CHECK(!packet_parse(&p, pkt.b, 27, ETH_P_IP));
	CHECK(!packet_parse(&p, pkt.b, 19 + quic.len, ETH_P_IP));
	// протокола вне TCP и UDP в построителе нет, правим заголовок
	pkt.b[9] = 1;
	CHECK(!packet_parse(&p, pkt.b, pkt.len, ETH_P_IP));
	static uint8_t vlan[70000];
	f.proto = 6;
	f.payload = hello.b;
	f.payload_len = hello.len;
	pk_packet(&pkt, &f);
	// старые ядра оставляют тег без TPID: TCI, внутренний ethertype, IP
	vlan[0] = 0;
	vlan[1] = 100;
	vlan[2] = 0x08;
	vlan[3] = 0x00;
	memcpy(vlan + 4, pkt.b, pkt.len);
	CHECK(!packet_parse(&p, vlan, 3, 0x8100));
	CHECK(packet_parse(&p, vlan, pkt.len + 4, 0x8100) && p.family == 4 && p.dport == 443);
	same(&p, &hello);
	// ethertype под тегом не сверяется, версию говорит сам заголовок
	vlan[2] = 0x86;
	vlan[3] = 0xdd;
	CHECK(packet_parse(&p, vlan, pkt.len + 4, 0x8100) && p.family == 4);
	vlan[4] = 0x30;
	CHECK(packet_parse(&p, vlan, pkt.len + 4, 0x8100) == false);
	memcpy(vlan + 4, pkt.b, pkt.len);
	CHECK(packet_parse(&p, vlan, pkt.len + 4, ETH_P_IP) == false);
	// QinQ: снаружи 802.1ad, внутри 802.1Q
	memmove(vlan + 8, vlan + 4, pkt.len);
	vlan[2] = 0x81;
	vlan[3] = 0x00;
	vlan[4] = 0;
	vlan[5] = 100;
	vlan[6] = 0x08;
	vlan[7] = 0x00;
	CHECK(packet_parse(&p, vlan, pkt.len + 8, 0x88a8) && p.family == 4 && p.dport == 443);
	same(&p, &hello);
	// новые ядра снимают тег сами, ethertype приходит битый
	CHECK(packet_parse(&p, pkt.b, pkt.len, 0x0229) && p.family == 4 && p.dport == 443);
	CHECK(packet_parse(&p, pkt.b, pkt.len, 0x8100) && p.family == 4);
	CHECK(!packet_parse(&p, pkt.b, 20, 0x0028));
	f.proto = 17;
	f.payload = quic.b;
	f.payload_len = quic.len;
	pk_packet(&pkt, &f);
	CHECK(pkt.len > 1200);
	for (size_t cut = 0; cut <= 80; cut++)
		CHECK(!packet_parse(&p, pkt.b, cut, ETH_P_IP));
	CHECK(!packet_parse(&p, pkt.b, 27, ETH_P_IP) && !packet_parse(&p, pkt.b, 28, ETH_P_IP));
	for (size_t cut = 0; cut <= pkt.len; cut++) {
		packet q;
		bool ok = packet_parse(&q, pkt.b, cut, ETH_P_IP);
		CHECK(ok == (cut >= pkt.len));
		if (ok)
			CHECK(q.proto == 17 && q.payload_len == quic.len && !memcmp(q.payload, quic.b, quic.len));
	}
	for (size_t i = 0; i < 28; i++)
		for (int bit = 0; bit < 8; bit++) {
			pkt.b[i] ^= (uint8_t)(1 << bit);
			CHECK(!packet_parse(&p, pkt.b, pkt.len, ETH_P_IP) || p.proto == 6 || p.proto == 17);
			pkt.b[i] ^= (uint8_t)(1 << bit);
		}
	ipaddr doc;
	CHECK(addr_parse(&doc, "2001:db8::1") && !addr_is_private(&doc));
	CHECK(addr_parse(&doc, "fd00::1") && addr_is_private(&doc));
	CHECK(addr_parse(&doc, "fe80::1") && addr_is_private(&doc));
	CHECK(addr_parse(&doc, "10.1.2.3") && addr_is_private(&doc) && addr_parse(&doc, "192.168.1.1") && addr_is_private(&doc));
	CHECK(addr_parse(&doc, "192.0.2.1") && !addr_is_private(&doc) && !addr_is_loopback(&doc));
	CHECK(addr_parse(&doc, "127.0.0.1") && addr_is_loopback(&doc) && addr_parse(&doc, "::1") && addr_is_loopback(&doc));
	CHECK(!addr_parse(&doc, "1.2.3.256") && !addr_parse(&doc, ":::") && !addr_parse(&doc, ""));
	return 0;
}
