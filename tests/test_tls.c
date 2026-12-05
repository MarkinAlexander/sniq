#include "pktlib.h"
#include "test.h"
#include "zapret2/tls.h"

static const char *host_name = "www.example.com";

static void probe(const uint8_t *d, size_t n, bool exact)
{
	char host[256];
	bool got = TLSHelloExtractHost(d, n, host, sizeof host, true);
	CHECK(!got || IsTLSClientHello(d, n, true));
	CHECK(!exact || !got || !strcmp(host, host_name));
	CHECK(!TLSHelloExtractHost(d, n, host, sizeof host, false) || !exact || !strcmp(host, host_name));
	if (n >= 11) {
		IsTLSRecordFull(d, n);
		IsTLSHandshakeFull(d, n);
	}
	TLSHelloExtractHostFromHandshake(d + 5, n > 5 ? n - 5 : 0, host, sizeof host, true);
}

int main(void)
{
	char host[256];
	pktbuf ch;
	pk_client_hello(&ch, host_name, 300);
	CHECK(ch.len == 412);
	CHECK(IsTLSClientHello(ch.b, ch.len, false));
	CHECK(!IsTLSClientHello(ch.b, 80, false));
	CHECK(IsTLSClientHello(ch.b, 80, true));
	CHECK(TLSHelloExtractHost(ch.b, ch.len, host, sizeof host, false) && !strcmp(host, host_name));
	CHECK(TLSHelloExtractHost(ch.b, 108, host, sizeof host, true) && !strcmp(host, host_name));
	CHECK(!TLSHelloExtractHost(ch.b, 107, host, sizeof host, true));
	ch.b[5] = 0x02;
	CHECK(!IsTLSClientHello(ch.b, ch.len, true));
	ch.b[5] = 0x01;
	ch.b[85] = 0x01;
	CHECK(!TLSHelloExtractHost(ch.b, ch.len, host, sizeof host, false));
	pk_client_hello(&ch, "API.Example.COM", 0);
	CHECK(TLSHelloExtractHost(ch.b, ch.len, host, sizeof host, false) && !strcmp(host, "api.example.com"));
	char long_name[300];
	memset(long_name, 'a', sizeof long_name - 1);
	long_name[sizeof long_name - 1] = 0;
	pk_client_hello(&ch, long_name, 0);
	// a name longer than the buffer is cut, the engine rejects names of that size
	CHECK(TLSHelloExtractHost(ch.b, ch.len, host, sizeof host, false) && strlen(host) == 255);
	pk_client_hello(&ch, host_name, 300);
	for (size_t cut = 0; cut <= ch.len; cut++) {
		uint8_t *p = malloc(cut ? cut : 1);
		CHECK(p);
		memcpy(p, ch.b, cut);
		probe(p, cut, true);
		free(p);
	}
	for (size_t i = 0; i < ch.len; i++)
		for (int bit = 0; bit < 8; bit++) {
			ch.b[i] ^= (uint8_t)(1 << bit);
			probe(ch.b, ch.len, false);
			ch.b[i] ^= (uint8_t)(1 << bit);
		}
	return 0;
}
