#include "pktlib.h"

#include "addr.h"
#include "util.h"
#include "zapret2/crypto/aes-gcm.h"
#include "zapret2/crypto/sha.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void pk_u64(pktbuf *b, uint64_t v)
{
	pk_u8(b, 0xc0 | (unsigned)(v >> 56));
	for (int i = 55; i >= 0; i -= 8)
		pk_u8(b, (unsigned)((v >> i) & 0xff));
}

void pk_reset(pktbuf *b)
{
	b->len = 0;
}

void pk_put(pktbuf *b, const void *d, size_t n)
{
	if (b->len + n > PKT_CAP)
		abort();
	memcpy(b->b + b->len, d, n);
	b->len += n;
}

void pk_u8(pktbuf *b, unsigned v)
{
	uint8_t x = (uint8_t)v;
	pk_put(b, &x, 1);
}

void pk_u16(pktbuf *b, unsigned v)
{
	uint8_t x[2] = { (uint8_t)(v >> 8), (uint8_t)v };
	pk_put(b, x, 2);
}

void pk_u24(pktbuf *b, unsigned v)
{
	uint8_t x[3] = { (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
	pk_put(b, x, 3);
}

void pk_u32(pktbuf *b, uint32_t v)
{
	uint8_t x[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
	pk_put(b, x, 4);
}

void pk_varint(pktbuf *b, uint64_t v)
{
	if (v < 64) {
		pk_u8(b, (unsigned)v);
	} else if (v < 16384) {
		pk_u16(b, (unsigned)(0x4000 | v));
	} else if (v < 1073741824) {
		pk_u32(b, (uint32_t)(0x80000000u | v));
	} else {
		pk_u64(b, v);
	}
}

static size_t hello_body(uint8_t *body, const char *sni, size_t pad)
{
	size_t nl = strlen(sni), n = 0;
	body[n++] = 0x03;
	body[n++] = 0x03;
	memset(body + n, 0x11, 32);
	n += 32;
	body[n++] = 32;
	memset(body + n, 0x22, 32);
	n += 32;
	body[n++] = 0;
	body[n++] = 2;
	body[n++] = 0x13;
	body[n++] = 0x01;
	body[n++] = 1;
	body[n++] = 0;
	size_t ext = 9 + nl + (pad ? 4 + pad : 0);
	body[n++] = (uint8_t)(ext >> 8);
	body[n++] = (uint8_t)ext;
	body[n++] = 0;
	body[n++] = 0;
	body[n++] = (uint8_t)((5 + nl) >> 8);
	body[n++] = (uint8_t)(5 + nl);
	body[n++] = (uint8_t)((nl + 3) >> 8);
	body[n++] = (uint8_t)(nl + 3);
	body[n++] = 0;
	body[n++] = (uint8_t)(nl >> 8);
	body[n++] = (uint8_t)nl;
	memcpy(body + n, sni, nl);
	n += nl;
	if (pad) {
		body[n++] = 0;
		body[n++] = 0x15;
		body[n++] = (uint8_t)(pad >> 8);
		body[n++] = (uint8_t)pad;
		memset(body + n, 0, pad);
		n += pad;
	}
	return n;
}

static size_t put_handshake(uint8_t *out, const char *sni, size_t pad)
{
	size_t n = hello_body(out + 4, sni, pad);
	out[0] = 0x01;
	out[1] = (uint8_t)(n >> 16);
	out[2] = (uint8_t)(n >> 8);
	out[3] = (uint8_t)n;
	return n + 4;
}

void pk_client_hello(pktbuf *b, const char *sni, size_t pad)
{
	uint8_t hs[4100];
	size_t hl = put_handshake(hs, sni, pad);
	pk_reset(b);
	pk_u8(b, 0x16);
	pk_u16(b, 0x0301);
	pk_u16(b, (unsigned)hl);
	pk_put(b, hs, hl);
}

size_t pk_handshake(uint8_t *out, const char *sni)
{
	return put_handshake(out, sni, 0);
}

void pk_http_request(pktbuf *b, const char *host, const char *path)
{
	char req[1024];
	int n = snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nUser-Agent: sniq-test\r\nAccept: */*\r\nHost: %s\r\n\r\n", path, host);
	if (n < 0 || (size_t)n >= sizeof req)
		abort();
	pk_reset(b);
	pk_put(b, req, (size_t)n);
}

static void expand_label(const uint8_t *secret, const char *label, uint8_t *out, size_t out_len)
{
	uint8_t info[128];
	size_t ll = strlen(label), n = 0;
	info[n++] = (uint8_t)(out_len >> 8);
	info[n++] = (uint8_t)out_len;
	info[n++] = (uint8_t)(6 + ll);
	memcpy(info + n, "tls13 ", 6);
	n += 6;
	memcpy(info + n, label, ll);
	n += ll;
	info[n++] = 0;
	if (hkdfExpand(SHA256, secret, SHA256HashSize, info, n, out, out_len))
		abort();
}

bool pk_quic_keys(const uint8_t *dcid, size_t dcid_len, uint8_t key[16], uint8_t iv[12], uint8_t hp[16])
{
	static const uint8_t salt[32] = {
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
	};
	uint8_t secret[SHA256HashSize], client[SHA256HashSize];
	if (hkdfExtract(SHA256, salt, sizeof salt, dcid, dcid_len, secret))
		return false;
	expand_label(secret, "client in", client, sizeof client);
	expand_label(client, "quic key", key, 16);
	expand_label(client, "quic iv", iv, 12);
	expand_label(client, "quic hp", hp, 16);
	return true;
}

void pk_quic_crypto(pktbuf *b, const uint8_t *dcid, size_t dcid_len, const uint8_t *data, size_t data_len, size_t data_off, uint32_t pn, size_t datagram_len)
{
	static bool ready;
	if (!ready && gcm_initialize())
		abort();
	ready = true;
	uint8_t key[16], iv[12], hp[16];
	if (!pk_quic_keys(dcid, dcid_len, key, iv, hp))
		abort();
	pktbuf f = { .len = 0 };
	pk_u8(&f, 0x06);
	pk_varint(&f, data_off);
	pk_varint(&f, data_len);
	pk_put(&f, data, data_len);
	size_t header = 10 + dcid_len, plain = datagram_len - header - 20;
	if (f.len > plain)
		abort();
	while (f.len < plain)
		pk_u8(&f, 0);
	uint8_t nonce[12], tag[16], crypt[PKT_CAP], aad[64], frame[PKT_CAP];
	memcpy(nonce, iv, 12);
	for (int i = 0; i < 4; i++)
		nonce[8 + i] ^= (uint8_t)(pn >> (24 - 8 * i));
	pk_reset(b);
	pk_u8(b, 0xc3);
	pk_u32(b, 0x00000001);
	pk_u8(b, (unsigned)dcid_len);
	pk_put(b, dcid, dcid_len);
	pk_u8(b, 0);
	pk_varint(b, 0);
	uint64_t lenval = plain + 20;
	if (lenval >= 16384)
		abort();
	pk_u16(b, (unsigned)(0x4000 | lenval));
	size_t pn_off = b->len;
	pk_u32(b, pn);
	memcpy(aad, b->b, pn_off + 4);
	memcpy(frame, f.b, f.len);
	if (aes_gcm_crypt(AES_ENCRYPT, crypt, frame, plain, key, 16, nonce, 12, aad, pn_off + 4, tag, 16))
		abort();
	pk_put(b, crypt, plain);
	pk_put(b, tag, 16);
	aes_context ctx;
	uint8_t mask[16];
	if (aes_setkey(&ctx, AES_ENCRYPT, hp, 16) || aes_cipher(&ctx, crypt, mask))
		abort();
	b->b[0] ^= mask[0] & 0x0f;
	for (int i = 0; i < 4; i++)
		b->b[pn_off + i] ^= mask[1 + i];
}

void pk_quic_initial(pktbuf *b, const uint8_t *dcid, size_t dcid_len, const char *sni, uint32_t pn, size_t datagram_len)
{
	uint8_t hs[4100];
	size_t hl = put_handshake(hs, sni, 0);
	pk_quic_crypto(b, dcid, dcid_len, hs, hl, 0, pn, datagram_len);
}

static uint16_t csum(const uint8_t *p, size_t n)
{
	uint32_t sum = 0;
	for (size_t i = 0; i + 1 < n; i += 2)
		sum += ld16(p + i);
	if (n & 1)
		sum += (uint32_t)p[n - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

void pk_packet(pktbuf *b, const pk_flow *f)
{
	ipaddr src, dst;
	if (!addr_parse(&src, f->src) || !addr_parse(&dst, f->dst) || src.family != f->family || dst.family != f->family || (f->proto != 6 && f->proto != 17))
		abort();
	size_t l4 = f->payload_len + (f->proto == 6 ? 20 : 8);
	pk_reset(b);
	if (f->family == 4) {
		size_t ihl = 20 + (size_t)(f->ip_opt & ~3);
		static const uint8_t zeros[40];
		pk_u8(b, (unsigned)(0x40 | ihl / 4));
		pk_u8(b, 0);
		pk_u16(b, (unsigned)(ihl + l4));
		pk_u16(b, f->id);
		pk_u16(b, f->frag_off);
		pk_u8(b, 64);
		pk_u8(b, (unsigned)f->proto);
		pk_u16(b, 0);
		pk_put(b, src.b, 4);
		pk_put(b, dst.b, 4);
		pk_put(b, zeros, ihl - 20);
		uint16_t c = csum(b->b, ihl);
		b->b[10] = (uint8_t)(c >> 8);
		b->b[11] = (uint8_t)c;
	} else {
		pk_u32(b, 0x60000000u);
		pk_u16(b, (unsigned)l4);
		pk_u8(b, (unsigned)f->proto);
		pk_u8(b, 64);
		pk_put(b, src.b, 16);
		pk_put(b, dst.b, 16);
	}
	size_t off = b->len;
	if (f->proto == 6) {
		pk_u16(b, f->sport);
		pk_u16(b, f->dport);
		pk_u32(b, f->seq);
		pk_u32(b, f->ack);
		pk_u8(b, 0x50);
		pk_u8(b, f->tcp_flags);
		pk_u16(b, f->window ? f->window : 65535);
		pk_u16(b, 0);
		pk_u16(b, 0);
	} else {
		pk_u16(b, f->sport);
		pk_u16(b, f->dport);
		pk_u16(b, (unsigned)l4);
		pk_u16(b, 0);
	}
	pk_put(b, f->payload, f->payload_len);
	uint8_t ph[40];
	size_t phl = f->family == 4 ? 12 : 40;
	if (f->family == 4) {
		memcpy(ph, src.b, 4);
		memcpy(ph + 4, dst.b, 4);
		ph[8] = 0;
		ph[9] = (uint8_t)f->proto;
		ph[10] = (uint8_t)(l4 >> 8);
		ph[11] = (uint8_t)l4;
	} else {
		memcpy(ph, src.b, 16);
		memcpy(ph + 16, dst.b, 16);
		ph[32] = (uint8_t)(l4 >> 24);
		ph[33] = (uint8_t)(l4 >> 16);
		ph[34] = (uint8_t)(l4 >> 8);
		ph[35] = (uint8_t)l4;
		ph[36] = 0;
		ph[37] = (uint8_t)f->proto;
		memset(ph + 38, 0, 2);
	}
	size_t total = phl + l4;
	uint8_t *tmp = malloc(total);
	if (!tmp)
		abort();
	memcpy(tmp, ph, phl);
	memcpy(tmp + phl, b->b + off, l4);
	uint16_t c = csum(tmp, total);
	free(tmp);
	b->b[off + (f->proto == 6 ? 16 : 6)] = (uint8_t)(c >> 8);
	b->b[off + (f->proto == 6 ? 16 : 6) + 1] = (uint8_t)c;
}

size_t pk_hex(const char *text, uint8_t *out, size_t cap)
{
	size_t n = 0;
	unsigned v = 0;
	bool hi = true;
	for (const char *p = text; *p; p++) {
		int d = *p >= '0' && *p <= '9' ? *p - '0' : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : *p >= 'A' && *p <= 'F' ? *p - 'A' + 10 : -1;
		if (d < 0)
			continue;
		if (hi) {
			v = (unsigned)d << 4;
			hi = false;
		} else {
			if (n == cap)
				abort();
			out[n++] = (uint8_t)(v | (unsigned)d);
			hi = true;
		}
	}
	if (!hi)
		abort();
	return n;
}

char *pk_fixture(const char *name)
{
	char path[1024];
	snprintf(path, sizeof path, "%s/%s", SNIQ_TESTDATA, name);
	size_t len;
	char *data = read_file(path, &len);
	if (!data) {
		perror(path);
		abort();
	}
	return data;
}
