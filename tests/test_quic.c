#include "pktlib.h"
#include "test.h"
#include "zapret2/crypto/aes-gcm.h"
#include "zapret2/quic_dissect.h"
#include "zapret2/tls.h"

#include <string.h>

static const uint8_t rfc_dcid[8] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };

int test_verbose;

static bool host_of(const uint8_t *p, size_t len, char *host, quic_cid_t *cid)
{
	uint8_t clean[4096], defrag[8192];
	size_t cl = sizeof clean, dl = sizeof defrag, hoff = 0, hlen = 0;
	bool full;
	bool ok = QUICExtractDCID(p, len, cid);
	SAY("dcid %d", ok);
	ok = ok && QUICDecryptInitial(p, len, clean, &cl);
	SAY("decrypt %d len %zu", ok, cl);
	if (!ok)
		return false;
	ok = QUICDefragCrypto(clean, cl, defrag, &dl, &full);
	SAY("defrag %d len %zu full %d", ok, dl, full);
	if (!ok)
		return false;
	ok = IsQUICCryptoHello(defrag, dl, &hoff, &hlen);
	SAY("hello %d off %zu len %zu", ok, hoff, hlen);
	if (!ok)
		return false;
	return TLSHelloExtractHostFromHandshake(defrag + hoff, hlen, host, 256, true);
}

int main(void)
{
	TEST_INIT();
	uint8_t key[16], iv[12], hp[16];
	CHECK(gcm_initialize() == 0);
	CHECK(pk_quic_keys(rfc_dcid, 8, key, iv, hp));
	CHECK(!memcmp(key, "\x1f\x36\x96\x13\xdd\x76\xd5\x46\x77\x30\xef\xcb\xe3\xb1\xa2\x2d", 16));
	CHECK(!memcmp(iv, "\xfa\x04\x4b\x2f\x42\xa3\xfd\x3b\x46\xfb\x25\x5c", 12));
	CHECK(!memcmp(hp, "\x9f\x50\x44\x9e\x04\xa0\xe8\x10\x28\x3a\x1e\x99\x33\xad\xed\xd2", 16));
	static uint8_t pkt[2048], crypto[1024], clean[4096], defrag[8192];
	char *hex = pk_fixture("rfc9001_a2_packet.hex");
	size_t plen = pk_hex(hex, pkt, sizeof pkt), clen = sizeof clean, dlen = sizeof defrag, hoff = 0, hlen = 0;
	free(hex);
	hex = pk_fixture("rfc9001_a2_crypto.hex");
	size_t flen = pk_hex(hex, crypto, sizeof crypto);
	free(hex);
	CHECK(plen == 1200 && flen == 245);
	CHECK(IsQUICInitial(pkt, plen));
	quic_cid_t cid;
	CHECK(QUICExtractDCID(pkt, plen, &cid) && cid.len == 8 && !memcmp(cid.cid, rfc_dcid, 8));
	CHECK(QUICDecryptInitial(pkt, plen, clean, &clen) && clen == 1162);
	CHECK(!memcmp(clean, crypto, flen));
	for (size_t i = flen; i < clen; i++)
		CHECK(clean[i] == 0);
	bool full;
	CHECK(QUICDefragCrypto(clean, clen, defrag, &dlen, &full) && full);
	CHECK(IsQUICCryptoHello(defrag, dlen, &hoff, &hlen));
	char host[256];
	CHECK(TLSHelloExtractHostFromHandshake(defrag + hoff, hlen, host, sizeof host, true) && !strcmp(host, "example.com"));
	pktbuf q;
	uint8_t dcid[20];
	for (size_t dl = 8; dl <= 20; dl += 6) {
		for (size_t i = 0; i < dl; i++)
			dcid[i] = (uint8_t)(i * 7 + dl);
		pk_quic_initial(&q, dcid, dl, "quic.example.net", (uint32_t)dl, 1200);
		CHECK(q.len == 1200);
		CHECK(host_of(q.b, q.len, host, &cid) && !strcmp(host, "quic.example.net") && cid.len == dl && !memcmp(cid.cid, dcid, dl));
	}
	pk_quic_initial(&q, dcid, 20, "quic.example.net", 5, 1400);
	CHECK(q.len == 1400 && host_of(q.b, q.len, host, &cid));
	uint8_t *v = malloc(1400);
	CHECK(v);
	memcpy(v, q.b, q.len);
	v[0] &= 0x7f;
	CHECK(!IsQUICInitial(v, q.len) && !QUICDecryptInitial(v, q.len, clean, &clen));
	memcpy(v, q.b, q.len);
	memset(v + 1, 0, 4);
	CHECK(!IsQUICInitial(v, q.len) && !QUICDecryptInitial(v, q.len, clean, &clen));
	memcpy(v, q.b, q.len);
	v[0] = 0xd0;
	CHECK(!IsQUICInitial(v, q.len));
	CHECK(!IsQUICInitial(q.b, 127) && !IsQUICInitial(q.b, 128) && IsQUICInitial(q.b, q.len));
	memcpy(v, q.b, q.len);
	for (size_t cut = 0; cut <= q.len; cut++) {
		uint8_t *p = malloc(cut ? cut : 1);
		CHECK(p);
		memcpy(p, q.b, cut);
		clen = sizeof clean;
		CHECK(QUICDecryptInitial(p, cut, clean, &clen) == (cut == q.len));
		free(p);
	}
	for (size_t i = 0; i < q.len; i++)
		for (int bit = 0; bit < 8; bit++) {
			v[i] ^= (uint8_t)(1 << bit);
			clen = sizeof clean;
			CHECK(!QUICDecryptInitial(v, q.len, clean, &clen));
			IsQUICInitial(v, q.len);
			v[i] ^= (uint8_t)(1 << bit);
		}
	CHECK(host_of(v, q.len, host, &cid));
	free(v);
	uint8_t hs[4100], clean_a[4096], clean_b[4096], both[8192];
	size_t hl = pk_handshake(hs, "split.example.org");
	pktbuf a, b;
	pk_quic_crypto(&a, dcid, 20, hs, 100, 0, 0, 1200);
	pk_quic_crypto(&b, dcid, 20, hs + 100, hl - 100, 100, 1, 1200);
	CHECK(!host_of(a.b, a.len, host, &cid) && !host_of(b.b, b.len, host, &cid));
	size_t la = sizeof clean_a, lb = sizeof clean_b;
	CHECK(QUICDecryptInitial(a.b, a.len, clean_a, &la) && QUICDecryptInitial(b.b, b.len, clean_b, &lb));
	memcpy(both, clean_a, la);
	memcpy(both + la, clean_b, lb);
	CHECK(QUICDefragCrypto(both, la + lb, defrag, &dlen, &full));
	CHECK(IsQUICCryptoHello(defrag, dlen, &hoff, &hlen) && TLSHelloExtractHostFromHandshake(defrag + hoff, hlen, host, sizeof host, true) && !strcmp(host, "split.example.org"));
	memcpy(both, clean_b, lb);
	memcpy(both + lb, clean_a, la);
	dlen = sizeof defrag;
	CHECK(QUICDefragCrypto(both, la + lb, defrag, &dlen, &full));
	CHECK(IsQUICCryptoHello(defrag, dlen, &hoff, &hlen) && TLSHelloExtractHostFromHandshake(defrag + hoff, hlen, host, sizeof host, true) && !strcmp(host, "split.example.org"));
	return 0;
}
