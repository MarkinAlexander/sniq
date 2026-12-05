#include "pktlib.h"
#include "test.h"
#include "zapret2/http.h"

int main(void)
{
	char host[256], req[128];
	int n = snprintf(req, sizeof req, "GET / HTTP/1.1\r\nUser-Agent: sniq-test\r\nAccept: */*\r\nHost: www.example.org\r\n\r\n");
	size_t len = (size_t)n, hoff = (size_t)(strstr(req, "Host:") - req), voff = hoff + 6;
	uint8_t *p = malloc(len);
	CHECK(p);
	memcpy(p, req, len);
	CHECK(IsHttp(p, len));
	CHECK(HttpExtractHost(p, len, host, sizeof host) && !strcmp(host, "www.example.org"));
	p[hoff] = 'h';
	CHECK(HttpExtractHost(p, len, host, sizeof host) && !strcmp(host, "www.example.org"));
	memcpy(p, req, len);
	memcpy(p + voff, "api.EXAMPLE.net", 15);
	CHECK(HttpExtractHost(p, len, host, sizeof host) && !strcmp(host, "api.example.net"));
	memcpy(p, req, len);
	p[6] = 'x';
	CHECK(!IsHttp(p, len));
	CHECK(HttpExtractHost(p, len, host, sizeof host));
	memcpy(p, req, len);
	CHECK(!HttpExtractHost(p, hoff, host, sizeof host));
	// the helper returns a cut header as a name, the engine waits for the whole header
	CHECK(HttpExtractHost(p, voff + 7, host, sizeof host) && !strcmp(host, "www.exa"));
	CHECK(!HttpExtractHost((const uint8_t *)"GET / HTTP/1.1\r\n\r\n", 19, host, sizeof host));
	CHECK(IsHttp((const uint8_t *)"POST /a HTTP/1.0\r\n\n", 20));
	for (size_t cut = 0; cut <= len; cut++) {
		if (HttpExtractHost(p, cut, host, sizeof host))
			CHECK(!strncmp(host, "www.example.org", strlen(host)));
		IsHttp(p, cut);
		HttpExtractHeader(p, cut, "\nHost:", host, sizeof host);
	}
	for (size_t i = 0; i < len; i++) {
		p[i] ^= 0x40;
		HttpExtractHost(p, len, host, sizeof host);
		IsHttp(p, len);
		p[i] ^= 0x40;
	}
	free(p);
	return 0;
}
