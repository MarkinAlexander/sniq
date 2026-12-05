#include "packet.h"

#include "util.h"

#include <string.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define ETH_P_VLAN 0x8100
#define ETH_P_VLAN_AD 0x88a8

static bool parse_l4(packet *p, const uint8_t *t, size_t len)
{
	if (p->proto == 6) {
		if (len < 20)
			return false;
		uint8_t doff = (uint8_t)((t[12] >> 4) * 4);
		if (doff < 20 || doff > len)
			return false;
		p->sport = ld16(t);
		p->dport = ld16(t + 2);
		p->tcp_seq = ld32(t + 4);
		p->tcp_flags = t[13];
		p->payload = t + doff;
		p->payload_len = len - doff;
		return true;
	}
	if (p->proto == 17) {
		if (len < 8)
			return false;
		uint16_t ulen = ld16(t + 4);
		if (ulen < 8 || ulen > len)
			return false;
		p->sport = ld16(t);
		p->dport = ld16(t + 2);
		p->payload = t + 8;
		p->payload_len = ulen - 8;
		return true;
	}
	return false;
}

static bool parse_ipv4(packet *p, const uint8_t *d, size_t len)
{
	if (len < 20 || (d[0] >> 4) != 4)
		return false;
	uint32_t ihl = (d[0] & 0x0f) * 4;
	if (ihl < 20 || ihl > len)
		return false;
	uint32_t total = ld16(d + 2);
	if (total > len)
		total = (uint32_t)len;
	if (total < ihl || (ld16(d + 6) & 0x1fff))
		return false;
	p->family = 4;
	addr_from_bytes(&p->src, AF_INET, d + 12);
	addr_from_bytes(&p->dst, AF_INET, d + 16);
	p->proto = d[9];
	p->ttl = d[8];
	return parse_l4(p, d + ihl, total - ihl);
}

static bool parse_ipv6(packet *p, const uint8_t *d, size_t len)
{
	if (len < 40 || (d[0] >> 4) != 6)
		return false;
	uint32_t plen = ld16(d + 4);
	if (plen + 40 > len)
		return false;
	p->family = 6;
	addr_from_bytes(&p->src, AF_INET6, d + 8);
	addr_from_bytes(&p->dst, AF_INET6, d + 24);
	p->proto = d[6];
	p->ttl = d[7];
	const uint8_t *h = d + 40;
	for (int i = 0; i < 8 && (p->proto == 0 || p->proto == 43 || p->proto == 44 || p->proto == 51 || p->proto == 60); i++) {
		size_t sz;
		if (plen < 2)
			return false;
		if (p->proto == 44) {
			if (plen < 8 || (ld16(h + 2) & 0x1fff))
				return false;
			sz = 8;
		} else if (p->proto == 51)
			sz = ((size_t)h[1] + 2) * 4;
		else
			sz = ((size_t)h[1] + 1) * 8;
		if (sz > plen)
			return false;
		p->proto = h[0];
		h += sz;
		plen -= (uint32_t)sz;
	}
	if (p->proto == 0 || p->proto == 43 || p->proto == 44 || p->proto == 51 || p->proto == 60)
		return false;
	return parse_l4(p, h, plen);
}

bool packet_parse(packet *p, const uint8_t *buf, size_t len, uint16_t protocol)
{
	memset(p, 0, sizeof *p);
	// тег VLAN в буфере без TPID: TCI, внутренний ethertype, IP
	if ((protocol == ETH_P_VLAN || protocol == ETH_P_VLAN_AD) && len > 4)
		return packet_parse(p, buf + 4, len - 4, ld16(buf + 2));
	if (!len)
		return false;
	// ethertype от ядра и версия в заголовке обязаны совпадать
	if ((buf[0] >> 4) == 4 && protocol == ETH_P_IP)
		return parse_ipv4(p, buf, len);
	if ((buf[0] >> 4) == 6 && protocol == ETH_P_IPV6)
		return parse_ipv6(p, buf, len);
	return false;
}
