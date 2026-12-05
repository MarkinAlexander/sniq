#ifndef SNIQ_LOG_H
#define SNIQ_LOG_H

#include <stdbool.h>

void log_init(bool use_syslog, int verbose);
void log_msg(const char *level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void log_dbg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#define log_info(...) log_msg("info", __VA_ARGS__)
#define log_warn(...) log_msg("warn", __VA_ARGS__)
#define log_err(...) log_msg("error", __VA_ARGS__)

#endif
