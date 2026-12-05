// Taken from zapret2 v1.0.8 (https://github.com/bol-van/zapret2), nfq2/protocol.c.
// Original code is MIT, Copyright (c) 2016-2026 bol-van. The MIT text is in
// LICENSES/MIT-zapret2.txt. Changes made for sniq are GPL-3.0-or-later:
// only the request line and Host header parts were kept.
#include "http.h"
#include "helpers.h"

#include <string.h>
#include <strings.h>
#include <ctype.h>

static const char * const http_methods[] = { "GET ","POST ","HEAD ","OPTIONS ","PUT ","DELETE ","CONNECT ","TRACE ", "PATCH ", NULL };
static const char *HttpMethod(const uint8_t *data, size_t len)
{
	const char * const *method;
	size_t method_len;

	if (len>=4)
	{
		for (method = http_methods; *method; method++)
		{
			method_len = strlen(*method);
			if (method_len <= len && !memcmp(data, *method, method_len))
				return *method;
		}
	}
	return NULL;
}
bool IsHttp(const uint8_t *data, size_t len)
{
	if (!HttpMethod(data,len)) return false;
	// GET /uri HTTP/1.1
	// skip method
	for(; len && *data!=' ' && *data!='\t' && *data!='\r' && *data!='\n'; data++, len--);
	if (!len || (*data!=' ' && *data!='\t')) return false;
	for(; len && (*data==' '|| *data=='\t'); data++, len--);
	// skip URI
	for(; len && *data!=' ' && *data!='\t' && *data!='\r' && *data!='\n'; data++, len--);
	if (!len || (*data!=' ' && *data!='\t')) return false;
	for(; len && (*data==' '|| *data=='\t'); data++, len--);
	if (len<10 || *data=='\r' || *data=='\n')  return false;
	return !memcmp(data,"HTTP/1.",7);
}
bool HttpExtractHeader(const uint8_t *data, size_t len, const char *header, char *buf, size_t len_buf)
{
	const uint8_t *p, *s, *e = data + len;

	if (buf && len_buf) *buf=0;

	p = (uint8_t*)strncasestr((char*)data, header, len);
	if (!p) return false;
	p += strlen(header);
	while (p < e && (*p == ' ' || *p == '\t')) p++;
	s = p;
	while (s < e && (*s != '\r' && *s != '\n' && *s != ' ' && *s != '\t')) s++;
	if (s > p)
	{
		size_t slen = s - p;
		if (buf && len_buf)
		{
			if (slen >= len_buf) slen = len_buf - 1;
			for (size_t i = 0; i < slen; i++) buf[i] = tolower(p[i]);
			buf[slen] = 0;
		}
		return true;
	}
	return false;
}
bool HttpExtractHost(const uint8_t *data, size_t len, char *host, size_t len_host)
{
	return HttpExtractHeader(data, len, "\nHost:", host, len_host);
}
