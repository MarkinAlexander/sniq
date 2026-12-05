#ifndef SNIQ_CAPTURE_H
#define SNIQ_CAPTURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <poll.h>

#include "bpf.h"
#include "config.h"

#define CAP_SOCK_MAX (INTERFACES_MAX + 1)

enum { CAP_LAN, CAP_OUT };

typedef struct {
	int fd;
	int kind;
	int ifindex;
	char ifname[32];
	uint32_t drops, sig;
} capsock;

typedef struct {
	capsock *socks[CAP_SOCK_MAX];
	int n;
	int failed_last;
	char last_error[160], reported[160];
} capture;

typedef struct {
	int opened, closed, failed, updated;
} cap_changes;

bool capture_open(capsock *s, const char *ifname, int kind, const config *cfg, char *err, size_t errcap);
bool capture_attach(capsock *s, const config *cfg, char *err, size_t errcap);
void capture_close(capsock *s);
int capture_detect_bridges(char out[][32], int max);
void capture_sync(capture *c, const config *cfg, cap_changes *ch);
void capture_drop(capture *c, capsock *s);
void capture_close_all(capture *c);
void capture_pollfds(const capture *c, struct pollfd *pfds);
uint32_t capture_drops(capsock *s);

#endif
