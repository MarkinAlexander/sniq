#ifndef SNIQ_ADDR_H
#define SNIQ_ADDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define ADDR_STR_LEN 64

typedef struct {
	uint8_t family;
	uint8_t len;
	uint8_t b[16];
} ipaddr;

bool addr_from_bytes(ipaddr *a, int family, const uint8_t *b);
bool addr_parse(ipaddr *a, const char *s);
void addr_format(const ipaddr *a, char *out, size_t cap);
void addr_format_cidr(const ipaddr *a, char *out, size_t cap);
bool addr_equal(const ipaddr *a, const ipaddr *b);
int addr_cmp(const ipaddr *a, const ipaddr *b);
bool addr_is_loopback(const ipaddr *a);
bool addr_is_private(const ipaddr *a);
bool addr_from_sockaddr(ipaddr *a, const struct sockaddr *sa);

typedef struct {
	ipaddr *v;
	size_t n, cap;
} locals;

locals *locals_create(void);
void locals_destroy(locals *l);
bool locals_refresh(locals *l, char *err, size_t errcap);
bool locals_has(const locals *l, const ipaddr *a);

#endif
