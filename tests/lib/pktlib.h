#ifndef SNIQ_TEST_PKTLIB_H
#define SNIQ_TEST_PKTLIB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PKT_CAP 70000

typedef struct {
	uint8_t b[PKT_CAP];
	size_t len;
} pktbuf;

typedef struct {
	int family;
	const char *src, *dst;
	int proto;
	uint16_t sport, dport, id, frag_off, window;
	uint8_t tcp_flags;
	uint32_t seq, ack;
	int ip_opt;
	const uint8_t *payload;
	size_t payload_len;
} pk_flow;

void pk_reset(pktbuf *b);
void pk_put(pktbuf *b, const void *d, size_t n);
void pk_u8(pktbuf *b, unsigned v);
void pk_u16(pktbuf *b, unsigned v);
void pk_u24(pktbuf *b, unsigned v);
void pk_u32(pktbuf *b, uint32_t v);
void pk_varint(pktbuf *b, uint64_t v);

void pk_client_hello(pktbuf *b, const char *sni, size_t pad);
size_t pk_handshake(uint8_t *out, const char *sni);
void pk_http_request(pktbuf *b, const char *host, const char *path);
void pk_quic_initial(pktbuf *b, const uint8_t *dcid, size_t dcid_len, const char *sni, uint32_t pn, size_t datagram_len);
void pk_quic_crypto(pktbuf *b, const uint8_t *dcid, size_t dcid_len, const uint8_t *data, size_t data_len, size_t data_off, uint32_t pn, size_t datagram_len);
bool pk_quic_keys(const uint8_t *dcid, size_t dcid_len, uint8_t key[16], uint8_t iv[12], uint8_t hp[16]);
void pk_packet(pktbuf *b, const pk_flow *f);

size_t pk_hex(const char *text, uint8_t *out, size_t cap);
char *pk_fixture(const char *name);

#endif
