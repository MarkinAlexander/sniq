#include "log.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>

static bool g_syslog;
static int g_verbose;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

void log_init(bool use_syslog, int verbose)
{
	g_syslog = use_syslog;
	g_verbose = verbose;
	if (use_syslog)
		openlog("sniq", LOG_PID, LOG_DAEMON);
}

static void emit(int prio, const char *level, const char *fmt, va_list ap)
{
	char buf[1024];
	vsnprintf(buf, sizeof buf, fmt, ap);
	if (g_syslog) {
		syslog(prio, "%s", buf);
		return;
	}
	pthread_mutex_lock(&g_mu);
	fprintf(stderr, "sniq: %s: %s\n", level, buf);
	fflush(stderr);
	pthread_mutex_unlock(&g_mu);
}

void log_msg(const char *level, const char *fmt, ...)
{
	int prio = LOG_INFO;
	if (!strcmp(level, "error"))
		prio = LOG_ERR;
	else if (!strcmp(level, "warn"))
		prio = LOG_WARNING;
	va_list ap;
	va_start(ap, fmt);
	emit(prio, level, fmt, ap);
	va_end(ap);
}

void log_dbg(const char *fmt, ...)
{
	if (!g_verbose)
		return;
	va_list ap;
	va_start(ap, fmt);
	emit(LOG_DEBUG, "debug", fmt, ap);
	va_end(ap);
}
