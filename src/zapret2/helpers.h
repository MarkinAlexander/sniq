#ifndef SNIQ_ZAPRET2_HELPERS_H
#define SNIQ_ZAPRET2_HELPERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

const char *strncasestr(const char *s, const char *find, size_t slen);
uint16_t pntoh16(const uint8_t *p);
void phton16(uint8_t *p, uint16_t v);
uint32_t pntoh24(const uint8_t *p);
void phton24(uint8_t *p, uint32_t v);
uint32_t pntoh32(const uint8_t *p);
void phton32(uint8_t *p, uint32_t v);
uint64_t pntoh64(const uint8_t *p);
void phton64(uint8_t *p, uint64_t v);

#endif
