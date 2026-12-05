#ifndef SNIQ_UTIL_H
#define SNIQ_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifndef SNIQ_VERSION
#define SNIQ_VERSION "dev"
#endif

extern const char sniq_version[];

uint64_t now_ms(void);
time_t now_wall(void);

static inline uint16_t ld16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t ld32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline uint32_t hash32(uint32_t h)
{
	h ^= h >> 16;
	h *= 0x7feb352du;
	h ^= h >> 15;
	h *= 0x846ca68bu;
	return h ^ (h >> 16);
}

bool parse_u32(const char *s, uint32_t *out);
char *read_file(const char *path, size_t *len);
bool write_file_atomic(const char *path, const void *data, size_t len);
void str_trim(char *s);
bool str_ends_with(const char *s, const char *suffix);

#endif
