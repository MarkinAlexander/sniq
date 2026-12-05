#include "api_priv.h"

#include "log.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define REQ_MAX 8192

bool api_stopping(api *a)
{
	pthread_mutex_lock(&a->mu);
	bool stop = a->stopping != 0;
	pthread_mutex_unlock(&a->mu);
	return stop;
}

bool api_send_all(int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		p += w;
		n -= (size_t)w;
	}
	return true;
}

static const char *reason(int status)
{
	switch (status) {
	case 200: return "OK";
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 503: return "Service Unavailable";
	default: return "Error";
	}
}

static bool respond(int fd, int status, const char *ctype, const char *body, size_t len)
{
	char head[256];
	int n = snprintf(head, sizeof head, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n", status, reason(status), ctype, len);
	return api_send_all(fd, head, (size_t)n) && api_send_all(fd, body, len);
}

bool api_respond_json(int fd, int status, jout *o)
{
	bool ok = jo_ok(o) && respond(fd, status, "application/json", o->buf ? o->buf : "", o->len);
	jo_free(o);
	return ok;
}

bool api_respond_error(int fd, int status, const char *msg)
{
	jout o;
	jo_init(&o);
	jo_lit(&o, "{\"error\":");
	jo_str(&o, msg, strlen(msg));
	jo_c(&o, '}');
	return api_respond_json(fd, status, &o);
}

static bool url_decode(char *out, const char *src, size_t cap)
{
	size_t n = 0;
	for (; *src; src++) {
		unsigned char c = (unsigned char)*src;
		if (c == '%' && src[1] && src[2]) {
			char hex[3] = { src[1], src[2], 0 };
			char *end;
			unsigned long v = strtoul(hex, &end, 16);
			if (*end || n + 1 >= cap)
				return false;
			out[n++] = (char)v;
			src += 2;
		} else {
			if (n + 1 >= cap)
				return false;
			out[n++] = c == '+' ? ' ' : (char)c;
		}
	}
	out[n] = 0;
	return true;
}

bool api_qget(const char *query, const char *key, char *out, size_t cap)
{
	if (!query)
		return false;
	size_t kl = strlen(key);
	for (const char *p = query; *p;) {
		const char *amp = strchr(p, '&');
		size_t seg = amp ? (size_t)(amp - p) : strlen(p);
		if (seg > kl && !strncmp(p, key, kl) && p[kl] == '=') {
			char tmp[REQ_MAX / 2];
			if (seg - kl - 1 >= sizeof tmp)
				return false;
			memcpy(tmp, p + kl + 1, seg - kl - 1);
			tmp[seg - kl - 1] = 0;
			return url_decode(out, tmp, cap);
		}
		if (!amp)
			break;
		p = amp + 1;
	}
	return false;
}

static bool header_value(const char *h, const char *name, char *out, size_t cap)
{
	size_t nl = strlen(name);
	for (const char *p = h; *p;) {
		const char *eol = strchr(p, '\n');
		size_t ln = eol ? (size_t)(eol - p) : strlen(p);
		if (ln > nl && !strncasecmp(p, name, nl) && p[nl] == ':') {
			const char *v = p + nl + 1, *end = p + ln;
			while (v < end && (*v == ' ' || *v == '\t'))
				v++;
			while (end > v && (end[-1] == '\r' || end[-1] == ' '))
				end--;
			if ((size_t)(end - v) >= cap)
				return false;
			memcpy(out, v, (size_t)(end - v));
			out[end - v] = 0;
			return true;
		}
		if (!eol)
			break;
		p = eol + 1;
	}
	return false;
}

static ssize_t read_head(int fd, char *buf, size_t cap)
{
	size_t n = 0;
	for (;;) {
		if (n + 1 >= cap)
			return -1;
		ssize_t r = recv(fd, buf + n, cap - 1 - n, 0);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			break;
		}
		n += (size_t)r;
		buf[n] = 0;
		if (strstr(buf, "\r\n\r\n") || strstr(buf, "\n\n"))
			break;
	}
	return n ? (ssize_t)n : -1;
}

static void route(api *a, int fd, char *req)
{
	char *eol = strchr(req, '\n');
	if (!eol) {
		api_respond_error(fd, 400, "bad request");
		return;
	}
	*eol = 0;
	char *sp = strchr(req, ' ');
	if (!sp) {
		api_respond_error(fd, 400, "bad request");
		return;
	}
	*sp = 0;
	char *target = sp + 1;
	sp = strchr(target, ' ');
	if (!sp) {
		api_respond_error(fd, 400, "bad request");
		return;
	}
	*sp = 0;
	char *query = strchr(target, '?');
	if (query)
		*query++ = 0;
	if (!strcmp(target, "/healthz")) {
		respond(fd, 200, "text/plain", "ok\n", 3);
		return;
	}
	pthread_mutex_lock(&a->cfg_mu);
	char want[192];
	if (*a->cfg.token)
		snprintf(want, sizeof want, "Bearer %s", a->cfg.token);
	else
		*want = 0;
	pthread_mutex_unlock(&a->cfg_mu);
	if (*want) {
		char auth[256];
		if (!header_value(eol + 1, "Authorization", auth, sizeof auth) || strcmp(auth, want)) {
			api_respond_error(fd, 401, "unauthorized");
			return;
		}
	}
	api_dispatch(a, fd, req, target, query);
}

static void *conn_thread(void *arg)
{
	conn *c = arg;
	api *a = c->a;
	int fd = c->fd;
	free(c);
	struct timeval tv = { .tv_sec = HTTP_TIMEOUT_S };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	char *buf = malloc(REQ_MAX);
	if (buf) {
		ssize_t n = read_head(fd, buf, REQ_MAX);
		if (n > 0)
			route(a, fd, buf);
		else
			api_respond_error(fd, 400, "bad request");
		free(buf);
	}
	shutdown(fd, SHUT_RDWR);
	close(fd);
	pthread_mutex_lock(&a->mu);
	a->active--;
	pthread_mutex_unlock(&a->mu);
	return NULL;
}

static void *accept_thread(void *arg)
{
	api *a = arg;
	for (;;) {
		struct pollfd p = { .fd = a->lfd, .events = POLLIN };
		if (poll(&p, 1, 300) <= 0) {
			if (api_stopping(a))
				break;
			continue;
		}
		int fd = accept(a->lfd, NULL, NULL);
		if (fd < 0) {
			if (api_stopping(a))
				break;
			continue;
		}
		pthread_mutex_lock(&a->mu);
		int active = ++a->active;
		pthread_mutex_unlock(&a->mu);
		if (active > a->max_conn) {
			respond(fd, 503, "text/plain", "busy\n", 5);
			shutdown(fd, SHUT_RDWR);
			close(fd);
			pthread_mutex_lock(&a->mu);
			a->active--;
			pthread_mutex_unlock(&a->mu);
			continue;
		}
		conn *c = malloc(sizeof *c);
		bool ok = c;
		if (c) {
			c->a = a;
			c->fd = fd;
			pthread_attr_t at;
			pthread_attr_init(&at);
			pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
			ok = pthread_create(&(pthread_t){ 0 }, &at, conn_thread, c) == 0;
			pthread_attr_destroy(&at);
		}
		if (!ok) {
			if (c)
				free(c);
			close(fd);
			pthread_mutex_lock(&a->mu);
			a->active--;
			pthread_mutex_unlock(&a->mu);
		}
	}
	return NULL;
}

api *api_start(engine *e, const config *c, const char *sources, char *err, size_t errcap)
{
	api *a = calloc(1, sizeof *a);
	if (!a) {
		snprintf(err, errcap, "out of memory");
		return NULL;
	}
	a->e = e;
	a->max_conn = c->api_max_conn;
	pthread_mutex_init(&a->mu, NULL);
	pthread_mutex_init(&a->cfg_mu, NULL);
	char host[64];
	uint16_t port;
	if (!split_hostport(c->listen, host, sizeof host, &port)) {
		snprintf(err, errcap, "listen: expected host:port");
		free(a);
		return NULL;
	}
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	char ports[8];
	snprintf(ports, sizeof ports, "%u", (unsigned)port);
	if (getaddrinfo(*host ? host : "0.0.0.0", ports, &hints, &res) != 0 || !res) {
		snprintf(err, errcap, "listen: bad address %s", c->listen);
		free(a);
		return NULL;
	}
	a->lfd = socket(res->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int one = 1;
	if (a->lfd >= 0)
		setsockopt(a->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (a->lfd < 0 || bind(a->lfd, res->ai_addr, res->ai_addrlen) != 0 || listen(a->lfd, 16) != 0) {
		snprintf(err, errcap, "listen %s: %s", c->listen, strerror(errno));
		if (a->lfd >= 0)
			close(a->lfd);
		freeaddrinfo(res);
		free(a);
		return NULL;
	}
	freeaddrinfo(res);
	api_update(a, c, sources);
	if (pthread_create(&a->thread, NULL, accept_thread, a) != 0) {
		snprintf(err, errcap, "cannot start api thread");
		close(a->lfd);
		free(a);
		return NULL;
	}
	return a;
}

void api_update(api *a, const config *c, const char *sources)
{
	pthread_mutex_lock(&a->cfg_mu);
	config_release(&a->cfg);
	a->cfg = *c;
	for (int i = 0; i < a->cfg.n_interfaces; i++)
		a->cfg.interfaces[i] = c->interfaces[i] ? strdup(c->interfaces[i]) : NULL;
	free(a->sources);
	a->sources = sources ? strdup(sources) : NULL;
	pthread_mutex_unlock(&a->cfg_mu);
}

void api_stop(api *a)
{
	if (!a)
		return;
	pthread_mutex_lock(&a->mu);
	a->stopping = 1;
	pthread_mutex_unlock(&a->mu);
	shutdown(a->lfd, SHUT_RDWR);
	close(a->lfd);
	pthread_join(a->thread, NULL);
	// ждём дольше таймаута чтения: поток соединения трогает api до самого выхода
	for (int i = 0; i < (HTTP_TIMEOUT_S + 5) * 50; i++) {
		pthread_mutex_lock(&a->mu);
		int active = a->active;
		pthread_mutex_unlock(&a->mu);
		if (!active)
			break;
		usleep(20000);
	}
	config_release(&a->cfg);
	free(a->sources);
	pthread_mutex_destroy(&a->mu);
	pthread_mutex_destroy(&a->cfg_mu);
	free(a);
}
