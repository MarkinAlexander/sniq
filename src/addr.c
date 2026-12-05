#include "addr.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool addr_from_bytes(ipaddr *a, int family, const uint8_t *b)
{
	if (family != AF_INET && family != AF_INET6)
		return false;
	if (family == AF_INET) {
		a->family = 4;
		a->len = 4;
		memcpy(a->b, b, 4);
		memset(a->b + 4, 0, 12);
		return true;
	}
	if (family == AF_INET6) {
		a->family = 6;
		a->len = 16;
		memcpy(a->b, b, 16);
		return true;
	}
	return false;
}

bool addr_parse(ipaddr *a, const char *s)
{
	uint8_t b[16];
	if (inet_pton(AF_INET, s, b) == 1)
		return addr_from_bytes(a, AF_INET, b);
	if (inet_pton(AF_INET6, s, b) == 1)
		return addr_from_bytes(a, AF_INET6, b);
	return false;
}

void addr_format(const ipaddr *a, char *out, size_t cap)
{
	if (a->family == 4)
		inet_ntop(AF_INET, a->b, out, (socklen_t)cap);
	else
		inet_ntop(AF_INET6, a->b, out, (socklen_t)cap);
}

void addr_format_cidr(const ipaddr *a, char *out, size_t cap)
{
	addr_format(a, out, cap);
	size_t n = strlen(out);
	snprintf(out + n, cap - n, "/%u", (unsigned)(a->family == 4 ? 32 : 128));
}

bool addr_equal(const ipaddr *a, const ipaddr *b)
{
	return a->family == b->family && !memcmp(a->b, b->b, 16);
}

int addr_cmp(const ipaddr *a, const ipaddr *b)
{
	if (a->family != b->family)
		return a->family < b->family ? -1 : 1;
	return memcmp(a->b, b->b, 16);
}

bool addr_is_loopback(const ipaddr *a)
{
	if (a->family == 4)
		return a->b[0] == 127;
	return !memcmp(a->b, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\1", 16);
}

bool addr_is_private(const ipaddr *a)
{
	if (a->family == 4) {
		if (a->b[0] == 10 || a->b[0] == 127)
			return true;
		if (a->b[0] == 192 && a->b[1] == 168)
			return true;
		if (a->b[0] == 172 && a->b[1] >= 16 && a->b[1] <= 31)
			return true;
		if (a->b[0] == 169 && a->b[1] == 254)
			return true;
		return false;
	}
	return (a->b[0] & 0xfe) == 0xfc || (a->b[0] == 0xfe && (a->b[1] & 0xc0) == 0x80);
}

bool addr_from_sockaddr(ipaddr *a, const struct sockaddr *sa)
{
	if (sa->sa_family == AF_INET)
		return addr_from_bytes(a, AF_INET, (const uint8_t *)&((const struct sockaddr_in *)sa)->sin_addr);
	if (sa->sa_family == AF_INET6)
		return addr_from_bytes(a, AF_INET6, (const uint8_t *)&((const struct sockaddr_in6 *)sa)->sin6_addr);
	return false;
}

locals *locals_create(void)
{
	return calloc(1, sizeof(locals));
}

void locals_destroy(locals *l)
{
	if (l) {
		free(l->v);
		free(l);
	}
}

bool locals_refresh(locals *l, char *err, size_t errcap)
{
	struct ifaddrs *ifa = NULL;
	if (getifaddrs(&ifa) != 0) {
		snprintf(err, errcap, "getifaddrs: %s", strerror(errno));
		return false;
	}
	size_t total = 0;
	for (struct ifaddrs *p = ifa; p; p = p->ifa_next)
		if (p->ifa_addr && (p->ifa_addr->sa_family == AF_INET || p->ifa_addr->sa_family == AF_INET6))
			total++;
	if (total > 256)
		total = 256;
	if (total > l->cap) {
		ipaddr *nv = realloc(l->v, total * sizeof(ipaddr));
		if (!nv) {
			freeifaddrs(ifa);
			snprintf(err, errcap, "out of memory");
			return false;
		}
		l->v = nv;
		l->cap = total;
	}
	size_t n = 0;
	for (struct ifaddrs *p = ifa; p && n < l->cap; p = p->ifa_next) {
		if (!p->ifa_addr || (p->ifa_addr->sa_family != AF_INET && p->ifa_addr->sa_family != AF_INET6))
			continue;
		ipaddr a;
		if (!addr_from_sockaddr(&a, p->ifa_addr))
			continue;
		bool dup = false;
		for (size_t i = 0; i < n; i++)
			if (addr_equal(&l->v[i], &a)) {
				dup = true;
				break;
			}
		if (!dup)
			l->v[n++] = a;
	}
	freeifaddrs(ifa);
	l->n = n;
	return true;
}

bool locals_has(const locals *l, const ipaddr *a)
{
	if (!l)
		return false;
	for (size_t i = 0; i < l->n; i++)
		if (addr_equal(&l->v[i], a))
			return true;
	return false;
}
