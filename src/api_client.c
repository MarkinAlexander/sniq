#include "api.h"

#include "util.h"

#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define REPLY_LIMIT (32u << 20)

static int dial(const char *listen, int timeout_s)
{
	char host[64], ports[8];
	uint16_t port;
	if (!split_hostport(listen, host, sizeof host, &port))
		return -1;
	snprintf(ports, sizeof ports, "%u", (unsigned)port);
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICSERV;
	if (getaddrinfo(*host ? host : "127.0.0.1", ports, &hints, &res) != 0 || !res)
		return -1;
	int fd = socket(res->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd >= 0) {
		struct timeval tv = { .tv_sec = timeout_s };
		if (timeout_s) {
			setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
			setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
		}
		if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
			close(fd);
			fd = -1;
		}
	}
	freeaddrinfo(res);
	return fd;
}

static bool send_request(int fd, const char *path, const char *token)
{
	char req[4096];
	const char *auth = token && *token ? token : NULL;
	int n = snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s%s%s\r\n", path, auth ? "Authorization: Bearer " : "", auth ? auth : "", auth ? "\r\n" : "");
	return n > 0 && (size_t)n < sizeof req && api_send_all(fd, req, (size_t)n);
}

bool api_request(const char *listen, const char *method, const char *path, const char *token, char **body, size_t *len, int *status, int timeout_s)
{
	*body = NULL;
	*len = 0;
	*status = 0;
	int fd = dial(listen, timeout_s);
	if (fd < 0)
		return false;
	char req[4096];
	const char *auth = token && *token ? token : NULL;
	int n = snprintf(req, sizeof req, "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s%s%s\r\n", method, path, auth ? "Authorization: Bearer " : "", auth ? auth : "", auth ? "\r\n" : "");
	if (n <= 0 || (size_t)n >= sizeof req || !api_send_all(fd, req, (size_t)n)) {
		close(fd);
		return false;
	}
	jout o;
	jo_init(&o);
	char buf[8192];
	for (;;) {
		ssize_t r = recv(fd, buf, sizeof buf, 0);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			break;
		}
		jo_raw(&o, buf, (size_t)r);
		if (!jo_ok(&o) || o.len > REPLY_LIMIT)
			break;
	}
	close(fd);
	if (!jo_ok(&o) || o.len < 12 || !o.buf) {
		jo_free(&o);
		return false;
	}
	*status = atoi(o.buf + 9);
	char *b = strstr(o.buf, "\r\n\r\n");
	if (b) {
		b += 4;
		size_t bl = o.len - (size_t)(b - o.buf);
		memmove(o.buf, b, bl + 1);
		o.len = bl;
	} else {
		o.buf[0] = 0;
		o.len = 0;
	}
	*body = o.buf;
	*len = o.len;
	return true;
}

bool api_stream(const char *listen, const char *path, const char *token)
{
	int fd = dial(listen, 0);
	if (fd < 0)
		return false;
	if (!send_request(fd, path, token)) {
		close(fd);
		return false;
	}
	char buf[8192];
	bool ok = true;
	for (;;) {
		ssize_t r = recv(fd, buf, sizeof buf, 0);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			ok = false;
			break;
		}
		if (!r)
			break;
		fwrite(buf, 1, (size_t)r, stdout);
		fflush(stdout);
	}
	close(fd);
	return ok;
}
