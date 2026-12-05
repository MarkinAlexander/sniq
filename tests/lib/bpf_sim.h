#ifndef SNIQ_TEST_BPF_SIM_H
#define SNIQ_TEST_BPF_SIM_H

#include <linux/filter.h>
#include <stddef.h>
#include <stdint.h>

uint32_t bpf_sim(const struct sock_filter *prog, unsigned len, const uint8_t *pkt, size_t plen, uint32_t pkttype, uint32_t mark, uint16_t protocol);

#endif
