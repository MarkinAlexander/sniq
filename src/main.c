#include "api.h"
#include "capture.h"
#include "config.h"
#include "engine.h"
#include "json.h"
#include "log.h"
#include "util.h"
#include "zapret2/crypto/aes-gcm.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <limits.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define RECV_BUF 65536
#define DRAIN_LIMIT 256
#define SYNC_PERIOD_MS 5000
#define TICK_PERIOD_MS 1000

typedef struct {
	const char *config_path, *listen, *token, *iface, *tls, *quic, *http, *skip_mark, *state, *pidfile;
	int own, local_dst;
	bool daemon, verbose, trace, show_version;
} opts;

static volatile sig_atomic_t g_stop, g_hup;

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		g_hup = 1;
	else
		g_stop = 1;
}

static void usage(FILE *out)
{
	fprintf(out, "sniq %s: passive table of server names and destination addresses\n\n", sniq_version);
	fprintf(out, "usage: sniq [-c config.json] [options]\n");
	fprintf(out, "       sniq [options] query NAME [--sub]      addresses of the name\n");
	fprintf(out, "       sniq [options] ips NAME [--sub] [--cidr]\n");
	fprintf(out, "       sniq [options] reverse IP\n");
	fprintf(out, "       sniq [options] dump [--since N --epoch N] [--proto tls,quic] [--family 4|6] [--name part] [--any text]\n");
	fprintf(out, "       sniq [options] events [--name part]     stream of new observations\n");
	fprintf(out, "       sniq [options] stats | config | clear | version | help\n\n");
	fprintf(out, "options:\n");
	fprintf(out, "  -c FILE            config file, default /opt/etc/sniq/sniq.json or /etc/sniq/sniq.json\n");
	fprintf(out, "  -i IF[,IF]         LAN bridges to capture, default autodetect, none disables\n");
	fprintf(out, "  --tls LIST         TCP ports with TLS, default 443\n");
	fprintf(out, "  --quic LIST        UDP ports with QUIC, default 443\n");
	fprintf(out, "  --http LIST        TCP ports with plain HTTP, default 80\n");
	fprintf(out, "  --listen ADDR:PORT API endpoint, default 127.0.0.1:8096\n");
	fprintf(out, "  --token TOKEN      API access token\n");
	fprintf(out, "  --own, --no-own    capture outgoing traffic of this machine, default on\n");
	fprintf(out, "  --skip-mark V/M    skip packets with this fwmark on the outgoing path,\n");
	fprintf(out, "                     default 0x40000000/0x40000000 (nfqws2), off disables\n");
	fprintf(out, "  --local-dst        do not skip connections to this machine itself\n");
	fprintf(out, "  --state FILE       save the table on stop and load it on start\n");
	fprintf(out, "  -d                 daemonize, log to syslog\n");
	fprintf(out, "  -P FILE            pid file\n");
	fprintf(out, "  -t                 print new observations\n");
	fprintf(out, "  -v                 verbose log\n");
	fprintf(out, "  -V, -h             version, help\n");
}

static const char *default_config_path(void)
{
	static const char *cands[] = { "/opt/etc/sniq/sniq.json", "/etc/sniq/sniq.json" };
	for (size_t i = 0; i < 2; i++)
		if (access(cands[i], R_OK) == 0)
			return cands[i];
	return NULL;
}

static bool copy_opt(char *dst, size_t cap, const char *src, const char *name, char *err, size_t errcap)
{
	if (strlen(src) >= cap) {
		snprintf(err, errcap, "%s: too long", name);
		return false;
	}
	strcpy(dst, src);
	return true;
}

static bool apply_opts(config *c, const opts *o, char *err, size_t errcap)
{
	if (o->listen && !copy_opt(c->listen, sizeof c->listen, o->listen, "--listen", err, errcap))
		return false;
	if (o->token && !copy_opt(c->token, sizeof c->token, o->token, "--token", err, errcap))
		return false;
	if (o->state && !copy_opt(c->state_file, sizeof c->state_file, o->state, "--state", err, errcap))
		return false;
	if (o->pidfile && !copy_opt(c->pidfile, sizeof c->pidfile, o->pidfile, "-P", err, errcap))
		return false;
	if (o->tls && !parse_portset(&c->tls, o->tls, err, errcap))
		return false;
	if (o->quic && !parse_portset(&c->quic, o->quic, err, errcap))
		return false;
	if (o->http && !parse_portset(&c->http, o->http, err, errcap))
		return false;
	if (o->own >= 0)
		c->own_traffic = o->own != 0;
	if (o->local_dst >= 0)
		c->capture_local_dst = o->local_dst != 0;
	if (o->skip_mark) {
		if (!strcmp(o->skip_mark, "off")) {
			c->skip_mark = c->skip_mask = 0;
		} else {
			char buf[64];
			if (!copy_opt(buf, sizeof buf, o->skip_mark, "--skip-mark", err, errcap))
				return false;
			char *slash = strchr(buf, '/');
			uint32_t mask = 0xFFFFFFFFu;
			if (slash)
				*slash++ = 0;
			if (!parse_u32(buf, &c->skip_mark) || (slash && !parse_u32(slash, &mask))) {
				snprintf(err, errcap, "--skip-mark: expected value/mask or off");
				return false;
			}
			c->skip_mask = mask;
			c->skip_mark &= mask;
		}
	}
	if (o->iface) {
		char buf[512];
		if (!copy_opt(buf, sizeof buf, o->iface, "-i", err, errcap))
			return false;
		char *names[INTERFACES_MAX];
		int n = 0;
		for (char *tok = strtok(buf, ", "); tok; tok = strtok(NULL, ", ")) {
			if (strlen(tok) >= 32 || n == INTERFACES_MAX) {
				snprintf(err, errcap, "-i: bad interface list");
				for (int i = 0; i < n; i++)
					free(names[i]);
				return false;
			}
			names[n++] = strdup(tok);
		}
		config_release(c);
		for (int i = 0; i < n; i++)
			c->interfaces[i] = names[i];
		c->n_interfaces = n;
		c->lan_off = false;
		for (int i = 0; i < n; i++)
			if (!strcmp(names[i], "none"))
				c->lan_off = true;
		if (c->lan_off)
			config_release(c);
	}
	return true;
}

static bool parse_opts(int argc, char **argv, opts *o, const char **bad)
{
	memset(o, 0, sizeof *o);
	o->own = o->local_dst = -1;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char **arg = NULL;
		if (!strcmp(a, "-c"))
			arg = &o->config_path;
		else if (!strcmp(a, "-i"))
			arg = &o->iface;
		else if (!strcmp(a, "--tls"))
			arg = &o->tls;
		else if (!strcmp(a, "--quic"))
			arg = &o->quic;
		else if (!strcmp(a, "--http"))
			arg = &o->http;
		else if (!strcmp(a, "--listen"))
			arg = &o->listen;
		else if (!strcmp(a, "--token"))
			arg = &o->token;
		else if (!strcmp(a, "--skip-mark") || !strcmp(a, "--skip_mark"))
			arg = &o->skip_mark;
		else if (!strcmp(a, "--state"))
			arg = &o->state;
		else if (!strcmp(a, "-P"))
			arg = &o->pidfile;
		else if (!strcmp(a, "--own"))
			o->own = 1;
		else if (!strcmp(a, "--no-own"))
			o->own = 0;
		else if (!strcmp(a, "--local-dst"))
			o->local_dst = 1;
		else if (!strcmp(a, "-d"))
			o->daemon = true;
		else if (!strcmp(a, "-t"))
			o->trace = true;
		else if (!strcmp(a, "-v"))
			o->verbose = true;
		else if (!strcmp(a, "-V") || !strcmp(a, "--version"))
			o->show_version = true;
		else if (!strcmp(a, "-h") || !strcmp(a, "--help"))
			return false;
		else {
			*bad = a;
			return false;
		}
		if (arg) {
			if (i + 1 >= argc) {
				*bad = a;
				return false;
			}
			*arg = argv[++i];
		}
	}
	return true;
}

static void print_time(long t, char *out, size_t cap)
{
	time_t now = (time_t)t;
	struct tm tm;
	gmtime_r(&now, &tm);
	strftime(out, cap, "%Y-%m-%d %H:%M", &tm);
}

static const char *field_str(const jval *o, const char *key)
{
	const char *s = json_str(json_obj_get(o, key));
	return s ? s : "";
}

static void join_proto(const jval *a, char *out, size_t cap)
{
	*out = 0;
	jval *proto = json_obj_get(a, "proto");
	for (size_t i = 0; i < json_len(proto); i++) {
		const char *p = json_str(json_at(proto, i));
		if (p && strlen(out) + strlen(p) + 2 < cap) {
			if (*out)
				strcat(out, ",");
			strcat(out, p);
		}
	}
}

static void print_addr(const jval *a, const char *indent)
{
	char protos[40], when[32];
	join_proto(a, protos, sizeof protos);
	print_time(json_int(json_obj_get(a, "last_seen"), 0), when, sizeof when);
	printf("%s%-39s %-12s %-6s %s  hits %ld\n", indent, field_str(a, "ip"), protos, field_str(a, "origin"), when, json_int(json_obj_get(a, "hits"), 0));
}

static jval *parse_body(const char *body)
{
	char err[128];
	jval *root = json_parse(body, strlen(body), err, sizeof err);
	if (!root)
		puts(body);
	return root;
}

static void print_query(const char *body)
{
	jval *root = parse_body(body);
	if (!root)
		return;
	jval *entries = json_obj_get(root, "entries");
	for (size_t i = 0; i < json_len(entries); i++) {
		jval *en = json_at(entries, i), *addrs = json_obj_get(en, "addresses");
		printf("%s\n", field_str(en, "name"));
		for (size_t k = 0; k < json_len(addrs); k++)
			print_addr(json_at(addrs, k), "  ");
	}
	json_free(root);
}

static void print_reverse(const char *body)
{
	jval *root = parse_body(body);
	if (!root)
		return;
	jval *names = json_obj_get(root, "names");
	printf("%s\n", field_str(root, "ip"));
	for (size_t i = 0; i < json_len(names); i++) {
		jval *n = json_at(names, i);
		char protos[40], when[32];
		join_proto(n, protos, sizeof protos);
		print_time(json_int(json_obj_get(n, "last_seen"), 0), when, sizeof when);
		printf("  %-40s %-12s %-6s %s  hits %ld\n", field_str(n, "name"), protos, field_str(n, "origin"), when, json_int(json_obj_get(n, "hits"), 0));
	}
	json_free(root);
}

static void print_list(const char *body, const char *key)
{
	jval *root = parse_body(body);
	if (!root)
		return;
	jval *list = json_obj_get(root, key);
	for (size_t i = 0; i < json_len(list); i++) {
		const char *s = json_str(json_at(list, i));
		if (s)
			puts(s);
	}
	json_free(root);
}

static void qadd(char *q, size_t cap, const char *key, const char *val)
{
	size_t n = strlen(q);
	int w = snprintf(q + n, cap - n, "%s%s=", n ? "&" : "", key);
	if (w < 0 || n + (size_t)w >= cap)
		return;
	n += (size_t)w;
	for (const unsigned char *p = (const unsigned char *)val; *p && n + 4 < cap; p++) {
		if (isalnum(*p) || strchr("-._~", *p))
			q[n++] = (char)*p;
		else
			n += (size_t)snprintf(q + n, 4, "%%%02X", *p);
	}
	q[n] = 0;
}

static int run_client(const char *cmd, int argc, char **argv, const config *c)
{
	static const char *value_opts[] = { "since", "epoch", "proto", "family", "name", "any" };
	char q[1024] = "", path[2048];
	const char *arg = NULL;
	for (int i = 0; i < argc; i++) {
		const char *a = argv[i];
		if (!strcmp(a, "--sub")) {
			qadd(q, sizeof q, "sub", "1");
			continue;
		}
		if (!strcmp(a, "--cidr")) {
			qadd(q, sizeof q, "format", "cidr");
			continue;
		}
		size_t k = 6;
		if (a[0] == '-' && a[1] == '-')
			for (k = 0; k < 6 && strcmp(a + 2, value_opts[k]); k++)
				;
		if (k < 6) {
			if (++i >= argc) {
				fprintf(stderr, "sniq: %s needs a value\n", a);
				return 2;
			}
			qadd(q, sizeof q, value_opts[k], argv[i]);
		} else if (a[0] == '-') {
			fprintf(stderr, "sniq: unknown option %s\n", a);
			return 2;
		} else if (!arg) {
			arg = a;
		} else {
			fprintf(stderr, "sniq: unexpected argument %s\n", a);
			return 2;
		}
	}
	if (!strcmp(cmd, "events")) {
		strcpy(path, "/api/v1/events");
		if (*q)
			strcat(strcat(path, "?"), q);
		return api_stream(c->listen, path, c->token) ? 0 : 1;
	}
	if (!strcmp(cmd, "clear"))
		strcpy(path, "/api/v1/table/clear");
	else {
		if (!strcmp(cmd, "query") || !strcmp(cmd, "ips") || !strcmp(cmd, "reverse")) {
			if (!arg && !strstr(q, "any=")) {
				fprintf(stderr, "sniq %s: name or --any is required\n", cmd);
				return 2;
			}
			if (arg)
				qadd(q, sizeof q, !strcmp(cmd, "reverse") ? "ip" : "name", arg);
		}
		snprintf(path, sizeof path, "/api/v1/%s%s%s", cmd, *q ? "?" : "", q);
	}
	char *body;
	size_t len;
	int status;
	if (!api_request(c->listen, !strcmp(cmd, "clear") ? "POST" : "GET", path, c->token, &body, &len, &status, 10)) {
		fprintf(stderr, "sniq: cannot reach the daemon at %s\n", c->listen);
		return 1;
	}
	if (status != 200)
		fprintf(stderr, "sniq: %s\n", body);
	else if (!strcmp(cmd, "query"))
		print_query(body);
	else if (!strcmp(cmd, "reverse"))
		print_reverse(body);
	else if (!strcmp(cmd, "ips"))
		print_list(body, strstr(q, "format=cidr") ? "cidrs" : "ips");
	else
		printf("%s\n", body);
	free(body);
	return status == 200 ? 0 : 1;
}

static bool daemonize(void)
{
	pid_t pid = fork();
	if (pid < 0)
		return false;
	if (pid > 0)
		_exit(0);
	if (setsid() < 0)
		return false;
	int nfd = open("/dev/null", O_RDWR);
	if (nfd >= 0) {
		dup2(nfd, 0);
		dup2(nfd, 1);
		dup2(nfd, 2);
		if (nfd > 2)
			close(nfd);
	}
	return true;
}

static void drain(engine *e, capsock *s, uint8_t *buf)
{
	struct sockaddr_ll sll;
	for (int i = 0; i < DRAIN_LIMIT; i++) {
		socklen_t slen = sizeof sll;
		ssize_t n = recvfrom(s->fd, buf, RECV_BUF, MSG_DONTWAIT, (struct sockaddr *)&sll, &slen);
		if (n <= 0)
			break;
		engine_input(e, buf, (size_t)n, ntohs(sll.sll_protocol), sll.sll_pkttype);
	}
	e->drops += capture_drops(s);
}

static void describe(const capture *cap, char *out, size_t size)
{
	size_t n = 0;
	*out = 0;
	for (int i = 0; i < cap->n && n + 1 < size; i++) {
		capsock *s = cap->socks[i];
		int w = snprintf(out + n, size - n, "%s%s", n ? "," : "", s->kind == CAP_OUT ? "own" : s->ifname);
		if (w < 0)
			break;
		n += (size_t)w;
	}
}

static void resync(capture *cap, const config *c, char *sources, size_t scap, api *a)
{
	cap_changes ch;
	capture_sync(cap, c, &ch);
	describe(cap, sources, scap);
	if (ch.opened || ch.closed)
		log_info("sources %s", *sources ? sources : "none");
	if (a && (ch.opened || ch.closed))
		api_update(a, c, sources);
}

static void reload(engine *e, capture *cap, api *a, config *c, const opts *o, char *sources, size_t scap)
{
	config n;
	config_default(&n);
	char err[256];
	bool ok = !o->config_path || config_load_file(&n, o->config_path, err, sizeof err);
	if (ok)
		ok = apply_opts(&n, o, err, sizeof err);
	if (ok)
		ok = config_validate(&n, err, sizeof err);
	if (!ok) {
		log_warn("reload: %s, keeping current settings", err);
		config_release(&n);
		return;
	}
	if (strcmp(n.listen, c->listen) || strcmp(n.token, c->token))
		log_warn("listen address and token take effect after restart");
	config_release(c);
	*c = n;
	engine_config(e, c);
	resync(cap, c, sources, scap, a);
	api_update(a, c, sources);
	log_info("config reloaded");
}

static int run_daemon(const opts *o, config *c)
{
	char err[256], sources[256] = "";
	log_init(o->daemon, o->verbose);
	if (o->daemon && !daemonize()) {
		log_err("cannot daemonize");
		return 1;
	}
	if (*c->pidfile) {
		FILE *f = fopen(c->pidfile, "w");
		if (f) {
			fprintf(f, "%d\n", (int)getpid());
			fclose(f);
		} else
			log_warn("cannot write pid file %s", c->pidfile);
	}
	signal(SIGPIPE, SIG_IGN);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	gcm_initialize();
	engine e;
	if (!engine_init(&e, c, err, sizeof err)) {
		log_err("%s", err);
		return 1;
	}
	e.trace = o->trace;
	capture cap;
	memset(&cap, 0, sizeof cap);
	uint8_t *buf = malloc(RECV_BUF);
	resync(&cap, c, sources, sizeof sources, NULL);
	api *a = api_start(&e, c, sources, err, sizeof err);
	if (!a || !buf) {
		log_err("%s", a ? "out of memory" : err);
		capture_close_all(&cap);
		engine_close(&e);
		free(buf);
		return 1;
	}
	if (*c->state_file) {
		if (table_load(e.tbl, c->state_file, err, sizeof err))
			log_info("loaded %s from %s", err, c->state_file);
		else
			log_warn("%s", err);
	}
	log_info("sniq %s, api on %s, sources %s", sniq_version, c->listen, *sources ? sources : "none");
	struct pollfd pfds[CAP_SOCK_MAX];
	uint64_t last_tick = 0, last_sync = 0;
	while (!g_stop) {
		if (g_hup) {
			g_hup = 0;
			reload(&e, &cap, a, c, o, sources, sizeof sources);
		}
		capture_pollfds(&cap, pfds);
		bool ready = poll(pfds, (nfds_t)cap.n, 400) > 0;
		// сначала LAN, потом исходящие: у транзитного пакета метка должна быть зарегистрирована
		for (int pass = 0; pass < 2; pass++)
			for (int i = 0; ready && i < cap.n; i++)
				if ((cap.socks[i]->kind == CAP_OUT) == (pass == 1) && (pfds[i].revents & POLLIN))
					drain(&e, cap.socks[i], buf);
		// сокет с ошибкой читается без паузы, убираем до пересинхрона
		for (int i = cap.n - 1; ready && i >= 0; i--)
			if (pfds[i].revents & (POLLERR | POLLNVAL)) {
				capsock *s = cap.socks[i];
				log_warn("capture on %s failed, reopening", s->kind == CAP_OUT ? "outgoing" : s->ifname);
				capture_drop(&cap, s);
				last_sync = 0;
			}
		uint64_t now = now_ms();
		engine_defer(&e, now);
		if (now - last_tick >= TICK_PERIOD_MS) {
			last_tick = now;
			engine_tick(&e, now);
		}
		if (now - last_sync >= SYNC_PERIOD_MS) {
			last_sync = now;
			locals_refresh(e.local_addrs, err, sizeof err);
			resync(&cap, c, sources, sizeof sources, a);
		}
	}
	if (*c->state_file) {
		if (table_save(e.tbl, c->state_file, err, sizeof err))
			log_info("table saved to %s", c->state_file);
		else
			log_warn("%s", err);
	}
	engine_defer(&e, UINT64_MAX);
	api_stop(a);
	capture_close_all(&cap);
	engine_close(&e);
	free(buf);
	if (*c->pidfile)
		unlink(c->pidfile);
	return 0;
}

int main(int argc, char **argv)
{
	static const char *commands[] = { "query", "ips", "reverse", "dump", "events", "stats", "config", "clear", "version", "help" };
	int at = 0;
	for (int i = 1; i < argc && !at; i++)
		for (size_t k = 0; k < sizeof commands / sizeof *commands; k++)
			if (!strcmp(argv[i], commands[k]))
				at = i;
	const char *cmd = at ? argv[at] : NULL;
	if (cmd && !strcmp(cmd, "help")) {
		usage(stdout);
		return 0;
	}
	opts o;
	const char *bad = NULL;
	if (!parse_opts(at ? at : argc, argv, &o, &bad)) {
		if (bad)
			fprintf(stderr, "sniq: bad option %s\n\n", bad);
		usage(bad ? stderr : stdout);
		return bad ? 2 : 0;
	}
	if (o.show_version || (cmd && !strcmp(cmd, "version"))) {
		printf("sniq %s\n", sniq_version);
		return 0;
	}
	if (!o.config_path)
		o.config_path = default_config_path();
	config c;
	config_default(&c);
	char err[256];
	if (o.config_path && !config_load_file(&c, o.config_path, err, sizeof err)) {
		fprintf(stderr, "sniq: %s\n", err);
		return 1;
	}
	if (!apply_opts(&c, &o, err, sizeof err) || !config_validate(&c, err, sizeof err)) {
		fprintf(stderr, "sniq: %s\n", err);
		return 1;
	}
	int rc = cmd ? run_client(cmd, argc - at - 1, argv + at + 1, &c) : run_daemon(&o, &c);
	config_release(&c);
	return rc;
}
