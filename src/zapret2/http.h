#ifndef SNIQ_ZAPRET2_HTTP_H
#define SNIQ_ZAPRET2_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool IsHttp(const uint8_t *data, size_t len);
bool HttpExtractHeader(const uint8_t *data, size_t len, const char *header, char *buf, size_t len_buf);
bool HttpExtractHost(const uint8_t *data, size_t len, char *host, size_t len_host);

#endif
