#include "addr.h"
#include "pktlib.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_SEGMENTS 8
#define BASE_SEQ 1000
#define SNIFF_BYTES 24

typedef struct {
	const char *iface, *to, *mac, *name, *dst, *src, *segments, *kind;
	uint16_t dport, sport, tci;
	int no_syn, synack, count, family, shift;
	uint32_t mark;
	bool vlan;
} opts;

static void usage(FILE *out)
{
	fprintf(out,
		"usage: pktgen --if IF --dst IP --name NAME {tls|http|quic}\n"
		"              [--to IF | --mac AA:BB:CC:DD:EE:FF] [--src IP] [--sport N] [--dport N]\n"
		"              [--vlan N] [--segments A-B,C-D] [--no-syn] [--synack] [--count N] [--mark M]\n"
		"              [--shift N]\n"
		"       pktgen sniff --if IF [--count N]\n\n"
		"Sends Ethernet frames with a ClientHello, an HTTP request or a QUIC Initial.\n"
		"--to takes the destination MAC from an interface, without it the frame is broadcast.\n"
		"--no-syn starts the TCP stream mid-way, --segments sends the given byte ranges of\n"
		"the stream in the given order (A- means up to the end), --synack answers the SYN\n"
		"from the server side. sniff prints what AF_PACKET sees on the interface.\n");
}

static bool parse_mac(const char *s, uint8_t *mac)
{
	unsigned v[6];
	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
		return false;
	for (int i = 0; i < 6; i++)
		mac[i] = (uint8_t)v[i];
	return true;
}

static bool parse_opts(int argc, char **argv, opts *o)
{
	int pos = 0;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char **arg = NULL;
		if (!strcmp(a, "--if"))
			arg = &o->iface;
		else if (!strcmp(a, "--to"))
			arg = &o->to;
		else if (!strcmp(a, "--mac"))
			arg = &o->mac;
		else if (!strcmp(a, "--name"))
			arg = &o->name;
		else if (!strcmp(a, "--dst"))
			arg = &o->dst;
		else if (!strcmp(a, "--src"))
			arg = &o->src;
		else if (!strcmp(a, "--segments"))
			arg = &o->segments;
		else if (!strcmp(a, "--no-syn"))
			o->no_syn = 1;
		else if (!strcmp(a, "--synack"))
			o->synack = 1;
		else if (!strcmp(a, "--help") || !strcmp(a, "-h"))
			return false;
		else if (a[0] == '-' && a[1]) {
			const char *value = i + 1 < argc ? argv[i + 1] : "";
			char *end;
			unsigned long n = strtoul(value, &end, 0);
			if (!*value || *end)
				return false;
			if (!strcmp(a, "--dport"))
				o->dport = (uint16_t)n;
			else if (!strcmp(a, "--sport"))
				o->sport = (uint16_t)n;
			else if (!strcmp(a, "--vlan"))
				o->vlan = true, o->tci = (uint16_t)n;
			else if (!strcmp(a, "--count"))
				o->count = (int)n;
			else if (!strcmp(a, "--mark"))
				o->mark = (uint32_t)n;
			else if (!strcmp(a, "--shift"))
				o->shift = (int)n;
			else
				return false;
			i++;
		} else {
			o->kind = a;
			pos++;
		}
		if (arg) {
			if (i + 1 >= argc)
				return false;
			*arg = argv[++i];
		}
	}
	return pos == 1;
}

static int open_sock(int type, const char *iface, uint32_t mark, int *ifindex)
{
	unsigned idx = if_nametoindex(iface);
	if (!idx)
		return -1;
	int fd = socket(AF_PACKET, type | SOCK_CLOEXEC, htons(ETH_P_ALL));
	if (fd < 0)
		return -1;
	if (mark && setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark) != 0) {
		close(fd);
		return -1;
	}
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof sll);
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = (int)idx;
	if (bind(fd, (struct sockaddr *)&sll, sizeof sll) != 0) {
		close(fd);
		return -1;
	}
	*ifindex = (int)idx;
	return fd;
}

static int sniff(const opts *o)
{
	int ifindex, fd = open_sock(SOCK_DGRAM, o->iface, 0, &ifindex);
	if (fd < 0) {
		fprintf(stderr, "pktgen: cannot open %s: %s\n", o->iface, strerror(errno));
		return 1;
	}
	uint8_t buf[70000];
	for (int n = 0; n < o->count;) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof sll;
		ssize_t r = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&sll, &slen);
		if (r <= 0)
			break;
		printf("%04x type=%u len=%zu if=%u", ntohs(sll.sll_protocol), sll.sll_pkttype, (size_t)r, sll.sll_ifindex);
		for (ssize_t i = 0; i < r && i < SNIFF_BYTES; i++)
			printf(" %02x", buf[i]);
		putchar('\n');
		fflush(stdout);
		n++;
	}
	close(fd);
	return 0;
}

static const uint8_t client_mac[6] = { 2, 0, 0, 0, 0, 1 };

static bool send_frame(int fd, int ifindex, const uint8_t *mac, const opts *o, const pktbuf *ip, uint16_t ethertype)
{
	uint8_t frame[PKT_CAP + 18];
	memcpy(frame, mac, 6);
	memcpy(frame + 6, client_mac, 6);
	size_t n = 12;
	uint16_t type = ethertype;
	if (o->vlan) {
		frame[n++] = 0x81;
		frame[n++] = 0x00;
		frame[n++] = (uint8_t)(o->tci >> 8);
		frame[n++] = (uint8_t)o->tci;
		type = 0x8100;
	}
	frame[n++] = (uint8_t)(type >> 8);
	frame[n++] = (uint8_t)type;
	memcpy(frame + n, ip->b, ip->len);
	n += ip->len;
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof sll);
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifindex;
	sll.sll_halen = 6;
	memcpy(sll.sll_addr, mac, 6);
	sll.sll_protocol = htons(type);
	return sendto(fd, frame, n, 0, (struct sockaddr *)&sll, sizeof sll) == (ssize_t)n;
}

static bool send_ip(int fd, int ifindex, const uint8_t *mac, const opts *o, const pk_flow *f)
{
	static pktbuf ip;
	pk_packet(&ip, f);
	return send_frame(fd, ifindex, mac, o, &ip, f->family == 4 ? ETH_P_IP : ETH_P_IPV6);
}

typedef struct {
	size_t from, to;
} range;

static size_t parse_ranges(const char *s, size_t total, range *r)
{
	if (!s) {
		r[0].from = 0;
		r[0].to = total;
		return 1;
	}
	size_t n = 0;
	char buf[256];
	snprintf(buf, sizeof buf, "%s", s);
	for (char *tok = strtok(buf, ","); tok && n < MAX_SEGMENTS; tok = strtok(NULL, ",")) {
		char *dash = strchr(tok, '-');
		if (!dash)
			break;
		*dash = 0;
		long a = atol(tok), b = dash[1] ? atol(dash + 1) : (long)total;
		if (a < 0 || b <= a || (size_t)b > total)
			break;
		r[n].from = (size_t)a;
		r[n].to = (size_t)b;
		n++;
	}
	return n;
}

static bool send_tcp(int fd, int ifindex, const uint8_t *mac, const opts *o, const pktbuf *payload, uint16_t sport)
{
	range r[MAX_SEGMENTS];
	size_t n = parse_ranges(o->segments, payload->len, r);
	if (!n)
		return false;
	pk_flow f = { .family = o->family, .src = o->src, .dst = o->dst, .proto = 6, .sport = sport, .dport = o->dport, .seq = BASE_SEQ - 1, .tcp_flags = 0x02 };
	if (!o->no_syn && !send_ip(fd, ifindex, mac, o, &f))
		return false;
	if (!o->no_syn && o->synack) {
		// ответ уходит на MAC клиента, мост возвращает его в тот же порт
		pk_flow a = { .family = o->family, .src = o->dst, .dst = o->src, .proto = 6, .sport = o->dport, .dport = sport, .seq = 4999, .ack = BASE_SEQ, .tcp_flags = 0x12 };
		if (!send_ip(fd, ifindex, client_mac, o, &a))
			return false;
	}
	for (size_t i = 0; i < n; i++) {
		f.seq = BASE_SEQ + (uint32_t)r[i].from;
		f.ack = 5001;
		f.tcp_flags = 0x18;
		f.payload = payload->b + r[i].from;
		f.payload_len = r[i].to - r[i].from;
		if (!send_ip(fd, ifindex, mac, o, &f))
			return false;
	}
	return true;
}

static bool send_quic(int fd, int ifindex, const uint8_t *mac, const opts *o, int variant)
{
	uint8_t dcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	dcid[7] = (uint8_t)(dcid[7] + variant + o->shift);
	pktbuf *q = malloc(sizeof *q);
	if (!q)
		return false;
	pk_quic_initial(q, dcid, sizeof dcid, o->name, (uint32_t)variant, 1200);
	pk_flow f = { .family = o->family, .src = o->src, .dst = o->dst, .proto = 17, .sport = (uint16_t)(o->sport + (unsigned)variant), .dport = o->dport, .payload = q->b, .payload_len = q->len };
	bool ok = send_ip(fd, ifindex, mac, o, &f);
	free(q);
	return ok;
}

int main(int argc, char **argv)
{
	opts o = { .sport = 40000, .count = 1 };
	if (!parse_opts(argc, argv, &o) || !o.iface || o.count < 1 || o.count > 1000) {
		usage(stderr);
		return 2;
	}
	if (!strcmp(o.kind, "sniff"))
		return sniff(&o);
	int quic = !strcmp(o.kind, "quic"), http = !strcmp(o.kind, "http");
	if ((!quic && !http && strcmp(o.kind, "tls")) || !o.name || !o.dst) {
		usage(stderr);
		return 2;
	}
	if (!o.dport)
		o.dport = http ? 80 : 443;
	ipaddr dst;
	if (!addr_parse(&dst, o.dst)) {
		fprintf(stderr, "pktgen: bad address %s\n", o.dst);
		return 2;
	}
	o.family = dst.family;
	if (!o.src)
		o.src = o.family == 4 ? "192.0.2.1" : "2001:db8::1";
	uint8_t mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	if (o.to) {
		struct ifreq ifr;
		snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", o.to);
		int s = socket(AF_INET, SOCK_DGRAM, 0);
		if (s < 0 || ioctl(s, SIOCGIFHWADDR, &ifr) != 0) {
			fprintf(stderr, "pktgen: cannot read MAC of %s\n", o.to);
			return 1;
		}
		close(s);
		memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
	} else if (o.mac && !parse_mac(o.mac, mac)) {
		fprintf(stderr, "pktgen: bad MAC %s\n", o.mac);
		return 2;
	}
	int ifindex;
	int fd = open_sock(SOCK_RAW, o.iface, o.mark, &ifindex);
	if (fd < 0) {
		fprintf(stderr, "pktgen: cannot open %s: %s\n", o.iface, strerror(errno));
		return 1;
	}
	static pktbuf payload;
	if (!quic) {
		if (http)
			pk_http_request(&payload, o.name, "/");
		else
			pk_client_hello(&payload, o.name, 400);
	}
	bool ok = true;
	for (int i = 0; ok && i < o.count; i++)
		ok = quic ? send_quic(fd, ifindex, mac, &o, i) : send_tcp(fd, ifindex, mac, &o, &payload, (uint16_t)(o.sport + (unsigned)i));
	close(fd);
	if (!ok) {
		fprintf(stderr, "pktgen: send failed: %s\n", strerror(errno));
		return 1;
	}
	return 0;
}
