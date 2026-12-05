#include "capture.h"

#include "addr.h"
#include "log.h"

#include <dirent.h>
#include <errno.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <unistd.h>

static void fill_spec(bpf_spec *spec, const config *cfg, int kind)
{
	memset(spec, 0, sizeof *spec);
	spec->pkttype = kind == CAP_LAN ? PACKET_HOST : PACKET_OUTGOING;
	spec->skip_mask = kind == CAP_OUT ? cfg->skip_mask : 0;
	spec->skip_value = kind == CAP_OUT ? cfg->skip_mark : 0;
	spec->tls = &cfg->tls;
	spec->http = &cfg->http;
	spec->quic = &cfg->quic;
}

static uint32_t hash_bytes(uint32_t h, const void *p, size_t n)
{
	for (const uint8_t *b = p; n--; b++)
		h = (h ^ *b) * 16777619u;
	return h;
}

static uint32_t filter_sig(const config *cfg, int kind)
{
	uint32_t h = 2166136261u;
	const portset *sets[3] = { &cfg->tls, &cfg->http, &cfg->quic };
	for (int i = 0; i < 3; i++)
		h = hash_bytes(hash_bytes(h, &sets[i]->n, sizeof sets[i]->n), sets[i]->v, (size_t)sets[i]->n * sizeof sets[i]->v[0]);
	if (kind == CAP_OUT)
		h = hash_bytes(hash_bytes(h, &cfg->skip_mark, sizeof cfg->skip_mark), &cfg->skip_mask, sizeof cfg->skip_mask);
	return h;
}

bool capture_attach(capsock *s, const config *cfg, char *err, size_t errcap)
{
	bpf_spec spec;
	fill_spec(&spec, cfg, s->kind);
	struct sock_fprog prog = bpf_build(&spec);
	if (!prog.filter) {
		snprintf(err, errcap, "cannot build packet filter");
		return false;
	}
	bool ok = setsockopt(s->fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) == 0;
	bpf_free(prog);
	if (!ok) {
		snprintf(err, errcap, "attach packet filter: %s", strerror(errno));
		return false;
	}
	s->sig = filter_sig(cfg, s->kind);
	return true;
}

bool capture_open(capsock *s, const char *ifname, int kind, const config *cfg, char *err, size_t errcap)
{
	memset(s, 0, sizeof *s);
	s->fd = -1;
	s->kind = kind;
	snprintf(s->ifname, sizeof s->ifname, "%s", ifname ? ifname : "");
	if ((s->fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(ETH_P_ALL))) < 0) {
		snprintf(err, errcap, "socket AF_PACKET: %s", strerror(errno));
		return false;
	}
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof sll);
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	if (ifname && *ifname && !(sll.sll_ifindex = s->ifindex = (int)if_nametoindex(ifname))) {
		snprintf(err, errcap, "interface %s not found", ifname);
		goto fail;
	}
	if (bind(s->fd, (struct sockaddr *)&sll, sizeof sll) != 0) {
		snprintf(err, errcap, "bind packet socket: %s", strerror(errno));
		goto fail;
	}
	int rcvbuf = 4 << 20;
	if (setsockopt(s->fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof rcvbuf) != 0)
		setsockopt(s->fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
	if (!capture_attach(s, cfg, err, errcap))
		goto fail;
	return true;
fail:
	close(s->fd);
	s->fd = -1;
	return false;
}

void capture_close(capsock *s)
{
	if (s->fd >= 0)
		close(s->fd);
	s->fd = -1;
}

// link-local адрес есть у любого моста, включая WAN
static bool lan_address(const ipaddr *a)
{
	return addr_is_private(a) && !(a->family == 6 && a->b[0] == 0xfe);
}

static bool is_bridge(const char *name)
{
	char path[256];
	snprintf(path, sizeof path, "/sys/class/net/%.200s/bridge", name);
	struct stat st;
	return stat(path, &st) == 0;
}

int capture_detect_bridges(char out[][32], int max)
{
	char all[INTERFACES_MAX][32];
	int n = 0;
	DIR *d = opendir("/sys/class/net");
	if (!d)
		return 0;
	for (struct dirent *de; n < INTERFACES_MAX && (de = readdir(d));)
		if (de->d_name[0] != '.' && strlen(de->d_name) < 32 && is_bridge(de->d_name))
			memcpy(all[n++], de->d_name, strlen(de->d_name) + 1);
	closedir(d);
	if (!n)
		return 0;
	struct ifaddrs *ifa = NULL;
	if (getifaddrs(&ifa) != 0)
		ifa = NULL;
	int m = 0;
	static const char *preferred[] = { "br0", "br-lan" };
	for (size_t p = 0; p < 2 && m < max; p++)
		for (int i = 0; i < n && m < max; i++)
			if (!strcmp(all[i], preferred[p]))
				memcpy(out[m++], all[i], 32);
	for (int i = 0; i < n && m < max; i++) {
		bool taken = false;
		for (int k = 0; k < m; k++)
			if (!strcmp(out[k], all[i]))
				taken = true;
		if (taken)
			continue;
		bool lan = !ifa;
		for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
			ipaddr a;
			if (p->ifa_addr && !strcmp(p->ifa_name, all[i]) && addr_from_sockaddr(&a, p->ifa_addr) && lan_address(&a))
				lan = true;
		}
		if (lan)
			memcpy(out[m++], all[i], 32);
	}
	freeifaddrs(ifa);
	return m;
}

static capsock *find(capture *c, int kind, const char *ifname)
{
	for (int i = 0; i < c->n; i++)
		if (c->socks[i]->kind == kind && !strcmp(c->socks[i]->ifname, ifname))
			return c->socks[i];
	return NULL;
}

void capture_drop(capture *c, capsock *s)
{
	for (int i = 0; i < c->n; i++)
		if (c->socks[i] == s) {
			c->socks[i] = c->socks[--c->n];
			break;
		}
	capture_close(s);
	free(s);
}

static void fail(capture *c, cap_changes *ch, const char *err)
{
	ch->failed++;
	snprintf(c->last_error, sizeof c->last_error, "%s", err);
}

void capture_sync(capture *c, const config *cfg, cap_changes *ch)
{
	char err[160];
	memset(ch, 0, sizeof *ch);
	c->last_error[0] = 0;
	char names[INTERFACES_MAX][32];
	const char *want[INTERFACES_MAX];
	int nwant = cfg->n_interfaces;
	for (int i = 0; i < nwant; i++)
		want[i] = cfg->interfaces[i];
	if (!nwant && !cfg->lan_off) {
		nwant = capture_detect_bridges(names, INTERFACES_MAX);
		for (int i = 0; i < nwant; i++)
			want[i] = names[i];
	}
	for (int i = 0; i < c->n;) {
		capsock *s = c->socks[i];
		bool keep = s->kind == CAP_OUT ? cfg->own_traffic : false;
		for (int k = 0; k < nwant && s->kind == CAP_LAN; k++)
			if (!strcmp(s->ifname, want[k]))
				keep = true;
		if (!keep) {
			log_info("%s %s: closed", s->kind == CAP_OUT ? "outgoing capture" : "lan capture", s->ifname);
			capture_drop(c, s);
			ch->closed++;
			continue;
		}
		// мост пересоздали под тем же именем: старый сокет держит мёртвый индекс
		if (s->kind == CAP_LAN && s->ifindex != (int)if_nametoindex(s->ifname)) {
			log_info("lan capture on %s: interface replaced", s->ifname);
			capture_drop(c, s);
			ch->closed++;
			continue;
		}
		if (s->sig != filter_sig(cfg, s->kind)) {
			if (capture_attach(s, cfg, err, sizeof err))
				ch->updated++;
			else {
				fail(c, ch, err);
				capture_drop(c, s);
				ch->closed++;
				continue;
			}
		}
		i++;
	}
	for (int k = 0; k < nwant; k++) {
		if (find(c, CAP_LAN, want[k]))
			continue;
		capsock *s = calloc(1, sizeof *s);
		if (!s)
			break;
		if (capture_open(s, want[k], CAP_LAN, cfg, err, sizeof err)) {
			c->socks[c->n++] = s;
			ch->opened++;
			log_info("lan capture on %s", want[k]);
		} else {
			fail(c, ch, err);
			free(s);
		}
	}
	if (cfg->own_traffic && !find(c, CAP_OUT, "")) {
		capsock *s = calloc(1, sizeof *s);
		if (s && capture_open(s, NULL, CAP_OUT, cfg, err, sizeof err)) {
			c->socks[c->n++] = s;
			ch->opened++;
			log_info("own traffic capture on all interfaces%s", cfg->skip_mask ? "" : ", marked packets are not skipped");
		} else {
			fail(c, ch, s ? err : "own traffic capture: out of memory");
			free(s);
		}
	}
	if (ch->updated)
		log_info("packet filter updated on %d socket(s)", ch->updated);
	if (ch->failed && (ch->failed != c->failed_last || strcmp(c->last_error, c->reported))) {
		snprintf(c->reported, sizeof c->reported, "%s", c->last_error);
		log_warn("%d capture socket(s) not opened, will retry: %s", ch->failed, c->reported);
	} else if (!ch->failed && c->failed_last)
		log_info("all capture sockets are open");
	c->failed_last = ch->failed;
}

void capture_close_all(capture *c)
{
	while (c->n)
		capture_drop(c, c->socks[0]);
}

void capture_pollfds(const capture *c, struct pollfd *pfds)
{
	for (int i = 0; i < c->n; i++) {
		pfds[i].fd = c->socks[i]->fd;
		pfds[i].events = POLLIN;
		pfds[i].revents = 0;
	}
}

uint32_t capture_drops(capsock *s)
{
	struct tpacket_stats st;
	socklen_t slen = sizeof st;
	memset(&st, 0, sizeof st);
	if (getsockopt(s->fd, SOL_PACKET, PACKET_STATISTICS, &st, &slen) != 0)
		return 0;
	s->drops += st.tp_drops;
	return st.tp_drops;
}
