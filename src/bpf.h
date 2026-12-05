#ifndef SNIQ_BPF_H
#define SNIQ_BPF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <linux/filter.h>

#include "config.h"

typedef struct {
	int pkttype;
	uint32_t skip_mask, skip_value;
	const portset *tls, *http, *quic;
} bpf_spec;

struct sock_fprog bpf_build(const bpf_spec *spec);
void bpf_free(struct sock_fprog prog);

#endif
