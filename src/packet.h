#ifndef SNIQ_PACKET_H
#define SNIQ_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "addr.h"

typedef struct {
	uint8_t family;
	ipaddr src, dst;
	uint8_t proto;
	uint8_t ttl;
	uint16_t sport, dport;
	uint32_t tcp_seq;
	uint8_t tcp_flags;
	const uint8_t *payload;
	size_t payload_len;
} packet;

bool packet_parse(packet *p, const uint8_t *buf, size_t len, uint16_t protocol);

#endif
