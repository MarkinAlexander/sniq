#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

const char sniq_version[] = SNIQ_VERSION;

uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

time_t now_wall(void)
{
	return time(NULL);
}

bool parse_u32(const char *s, uint32_t *out)
{
	if (!s || !*s)
		return false;
	bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
	if (!hex && (s[0] < '0' || s[0] > '9'))
		return false;
	if (hex && !(s[2] >= '0' && s[2] <= '9') && !(s[2] >= 'a' && s[2] <= 'f') && !(s[2] >= 'A' && s[2] <= 'F'))
		return false;
	errno = 0;
	char *end;
	unsigned long v = strtoul(s, &end, hex ? 16 : 10);
	if (errno || *end || v > 0xFFFFFFFFul)
		return false;
	*out = (uint32_t)v;
	return true;
}

char *read_file(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	if (!f)
		return NULL;
	size_t cap = 4096, n = 0;
	char *buf = malloc(cap);
	bool ok = buf != NULL;
	while (ok) {
		size_t r = fread(buf + n, 1, cap - n - 1, f);
		n += r;
		if (r == 0) {
			ok = !ferror(f);
			break;
		}
		if (cap - n - 1 == 0) {
			if (cap >= (4u << 20)) {
				ok = false;
				break;
			}
			char *nb = realloc(buf, cap * 2);
			if (!nb) {
				ok = false;
				break;
			}
			buf = nb;
			cap *= 2;
		}
	}
	fclose(f);
	if (!ok) {
		free(buf);
		return NULL;
	}
	buf[n] = 0;
	*len = n;
	return buf;
}

bool write_file_atomic(const char *path, const void *data, size_t len)
{
	size_t n = strlen(path);
	char *tmp = malloc(n + 5);
	if (!tmp)
		return false;
	memcpy(tmp, path, n);
	memcpy(tmp + n, ".tmp", 5);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		free(tmp);
		return false;
	}
	const uint8_t *p = data;
	bool ok = true;
	while (len) {
		ssize_t w = write(fd, p, len);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			ok = false;
			break;
		}
		p += w;
		len -= (size_t)w;
	}
	if (close(fd) != 0)
		ok = false;
	if (ok)
		ok = rename(tmp, path) == 0;
	if (!ok)
		unlink(tmp);
	free(tmp);
	return ok;
}

void str_trim(char *s)
{
	size_t n = strlen(s);
	while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
		s[--n] = 0;
	char *p = s;
	while (*p == ' ' || *p == '\t')
		p++;
	if (p != s)
		memmove(s, p, n - (size_t)(p - s) + 1);
}

bool str_ends_with(const char *s, const char *suffix)
{
	size_t n = strlen(s), m = strlen(suffix);
	return n >= m && !strcmp(s + n - m, suffix);
}
