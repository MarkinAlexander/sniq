#include "engine.h"

#include "log.h"
#include "packet.h"
#include "util.h"
#include "zapret2/http.h"
#include "zapret2/quic_dissect.h"
#include "zapret2/tls.h"

#include <ctype.h>
#include <linux/if_packet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { D_MORE, D_FOUND, D_NO };

#define SEEN_SLOTS 8192
#define SEEN_TTL_MS 30000u

static const char *proto_names[] = { "", "tls", "quic", "tls,quic", "http", "tls,http", "quic,http", "tls,quic,http" };

bool engine_init(engine *e, const config *c, char *err, size_t errcap)
{
	memset(e, 0, sizeof *e);
	e->cfg = *c;
	memset(e->cfg.interfaces, 0, sizeof e->cfg.interfaces);
	e->cfg.n_interfaces = 0;
	if (!(e->tbl = table_create(c, err, errcap)))
		return false;
	if (!flowtab_init(&e->flows, c->flow_max, c->flow_idle_ms, c->flow_buf_limit) || !quictab_init(&e->quic, c->quic_max, c->quic_idle_ms)) {
		snprintf(err, errcap, "cannot allocate flow tables");
		engine_close(e);
		return false;
	}
	e->scratch = malloc(FLOW_WINDOW);
	e->qclean = malloc(QUIC_CLEAN_MAX);
	e->qdefrag = malloc(QUIC_PLAIN_MAX);
	e->local_addrs = locals_create();
	if (!e->scratch || !e->qclean || !e->qdefrag || !e->local_addrs) {
		snprintf(err, errcap, "out of memory");
		engine_close(e);
		return false;
	}
	e->seen = calloc(SEEN_SLOTS, sizeof *e->seen);
	e->defer = malloc((size_t)DEFER_MAX * DEFER_BUF);
	if (!e->seen || !e->defer) {
		snprintf(err, errcap, "out of memory");
		engine_close(e);
		return false;
	}
	e->started_ms = now_ms();
	return true;
}

void engine_close(engine *e)
{
	free(e->seen);
	free(e->defer);
	free(e->scratch);
	free(e->qclean);
	free(e->qdefrag);
	locals_destroy(e->local_addrs);
	flowtab_close(&e->flows);
	quictab_close(&e->quic);
	table_destroy(e->tbl);
	memset(e, 0, sizeof *e);
}

void engine_config(engine *e, const config *c)
{
	e->cfg = *c;
	memset(e->cfg.interfaces, 0, sizeof e->cfg.interfaces);
	e->cfg.n_interfaces = 0;
	table_set_limits(e->tbl, c);
}

size_t engine_memory(const engine *e)
{
	return flowtab_mem(&e->flows) + quictab_mem(&e->quic) + FLOW_WINDOW + QUIC_CLEAN_MAX + QUIC_PLAIN_MAX;
}

static void observe(engine *e, const char *name, const ipaddr *addr, int proto, int origin)
{
	e->observations++;
	if (!table_observe(e->tbl, name, strlen(name), addr, proto, origin))
		return;
	e->logged++;
	if (e->trace) {
		char a[ADDR_STR_LEN];
		addr_format(addr, a, sizeof a);
		log_info("%s %s -> %s", proto_names[proto & 7], name, a);
	}
}

static bool normalize_host(char *host)
{
	size_t n = strlen(host);
	for (char *p = host; *p; p++)
		*p = (char)tolower((unsigned char)*p);
	// имя, не влезшее в буфер, обрезано
	if (n >= HOST_MAX_LEN)
		return false;
	if (n && host[n - 1] == '.')
		host[--n] = 0;
	if (*host == '[' || !n)
		return false;
	int colons = 0;
	for (char *p = host; *p; p++)
		if (*p == ':')
			colons++;
	if (colons > 1)
		return false;
	if (colons == 1)
		*strchr(host, ':') = 0;
	if (!*host)
		return false;
	ipaddr a;
	return !addr_parse(&a, host);
}

static bool http_like(const uint8_t *d, size_t n)
{
	static const char *methods[] = { "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT " };
	for (size_t i = 0; i < sizeof methods / sizeof *methods; i++)
		if (n >= strlen(methods[i]) && !memcmp(d, methods[i], strlen(methods[i])))
			return true;
	return false;
}

static bool headers_done(const uint8_t *d, size_t n)
{
	for (size_t i = 0; i + 1 < n; i++)
		if (d[i] == '\n' && (d[i + 1] == '\n' || (d[i + 1] == '\r' && i + 2 < n && d[i + 2] == '\n')))
			return true;
	return false;
}

static int dissect(const uint8_t *d, size_t n, int kinds, char *name, int *proto)
{
	if (!n)
		return D_MORE;
	if ((kinds & PROTO_TLS) && IsTLSClientHello(d, n, true)) {
		if (TLSHelloExtractHost(d, n, name, HOST_MAX_LEN + 1, true) && normalize_host(name)) {
			*proto = PROTO_TLS;
			return D_FOUND;
		}
		return IsTLSRecordFull(d, n) ? D_NO : D_MORE;
	}
	// хост берём только от целых заголовков: обрезанный Host даёт обрезанное имя
	if ((kinds & PROTO_HTTP) && http_like(d, n)) {
		if (!headers_done(d, n))
			return D_MORE;
		if (HttpExtractHost(d, n, name, HOST_MAX_LEN + 1) && normalize_host(name)) {
			*proto = PROTO_HTTP;
			return D_FOUND;
		}
		return D_NO;
	}
	return n < 11 ? D_MORE : D_NO;
}

static void tcp_input(engine *e, const packet *p, int origin, uint64_t now)
{
	int kinds = 0;
	if (portset_has(&e->cfg.tls, p->dport))
		kinds |= PROTO_TLS;
	if (portset_has(&e->cfg.http, p->dport))
		kinds |= PROTO_HTTP;
	if (!kinds)
		return;
	flowkey k = { .family = p->family, .sport = p->sport, .dport = p->dport, .src = p->src, .dst = p->dst };
	flow *f = flowtab_get(&e->flows, &k, now, true);
	if (!f)
		return;
	if (!p->payload_len) {
		// SYN задаёт начало потока: без него сегмент перед первым увиденным может прийти позже
		if ((p->tcp_flags & 0x12) == 0x02 && f->state == FLOW_COLLECT && !f->npieces) {
			f->anchor = (int32_t)(p->tcp_seq + 1);
			f->anchored = 1;
		}
		return;
	}
	if (f->state != FLOW_COLLECT) {
		e->flow_skip++;
		return;
	}
	uint32_t seq = p->tcp_seq + ((p->tcp_flags & 0x02) ? 1 : 0);
	if (!flow_put(&e->flows, f, seq, p->payload, p->payload_len)) {
		if (f->state == FLOW_DEAD)
			e->flow_dead++;
		return;
	}
	char name[HOST_MAX_LEN + 1];
	int proto = 0;
	int32_t start;
	size_t n = flow_prefix(f, e->scratch, FLOW_WINDOW, &start);
	switch (dissect(e->scratch, n, kinds, name, &proto)) {
	case D_FOUND:
		flow_stop(&e->flows, f, FLOW_DONE);
		observe(e, name, &p->dst, proto, origin);
		break;
	case D_NO:
		if (f->anchored && !start) {
			flow_stop(&e->flows, f, FLOW_DEAD);
			e->flow_dead++;
		}
		break;
	default:
		break;
	}
}

static size_t varint(const uint8_t *p, size_t len, uint64_t *v)
{
	if (!len)
		return 0;
	size_t n = (size_t)1 << (*p >> 6);
	if (n > len)
		return 0;
	uint64_t x = 0;
	for (size_t i = 0; i < n; i++)
		x = x << 8 | p[i];
	*v = x & ((1ull << (n * 8 - 2)) - 1);
	return n;
}

static bool initial_len(const uint8_t *d, size_t len, size_t *plen)
{
	if (len < 7 || !(*d & 0x80))
		return false;
	size_t o = 6 + d[5], n;
	uint64_t tok, pay;
	if (o >= len)
		return false;
	o += 1 + d[o];
	if (o >= len || !(n = varint(d + o, len - o, &tok)) || tok > len - o - n)
		return false;
	o += n + tok;
	if (o >= len || !(n = varint(d + o, len - o, &pay)))
		return false;
	*plen = o + n + pay;
	return *plen <= len;
}

// false, если в открытом тексте только padding, ping и crypto: такие пакеты
// ничего не дают, но сессию закрывать рано
static bool foreign_frames(const uint8_t *d, size_t len)
{
	size_t pos = 0;
	while (pos < len) {
		uint64_t ft, a, b;
		size_t n = varint(d + pos, len - pos, &ft);
		if (!n)
			return true;
		pos += n;
		if (ft <= 1)
			continue;
		if (ft != 6)
			return true;
		if (!(n = varint(d + pos, len - pos, &a)))
			return true;
		pos += n;
		if (!(n = varint(d + pos, len - pos, &b)) || b > len - pos - n)
			return true;
		pos += n + b;
	}
	return false;
}

static void quic_packet(engine *e, const uint8_t *d, size_t len, const packet *p, int origin, uint64_t now)
{
	quic_cid_t cid;
	if (!QUICExtractDCID(d, len, &cid))
		return;
	qsession *s = quictab_get(&e->quic, cid.cid, cid.len, now, true);
	if (!s)
		return;
	if (s->state != QUIC_PENDING) {
		e->quic_skip++;
		return;
	}
	size_t clean_len = QUIC_CLEAN_MAX;
	if (!QUICDecryptInitial(d, len, e->qclean, &clean_len)) {
		if (++s->attempts >= 4) {
			quic_session_stop(s, QUIC_DEAD);
			e->quic_dead++;
		}
		return;
	}
	if (foreign_frames(e->qclean, clean_len)) {
		quic_session_stop(s, QUIC_DEAD);
		e->quic_dead++;
		return;
	}
	if (!quic_session_push(s, e->qclean, clean_len)) {
		quic_session_stop(s, QUIC_DEAD);
		e->quic_dead++;
		return;
	}
	size_t defrag_len = QUIC_PLAIN_MAX, hoff = 0, hlen = 0;
	bool full;
	if (!QUICDefragCrypto(s->plain, s->plain_len, e->qdefrag, &defrag_len, &full) || !IsQUICCryptoHello(e->qdefrag, defrag_len, &hoff, &hlen)) {
		if (s->plain_len >= QUIC_PLAIN_MAX / 2) {
			quic_session_stop(s, QUIC_DEAD);
			e->quic_dead++;
		}
		return;
	}
	char name[HOST_MAX_LEN + 1];
	if (TLSHelloExtractHostFromHandshake(e->qdefrag + hoff, hlen, name, sizeof name, true) && normalize_host(name)) {
		quic_session_stop(s, QUIC_DONE);
		observe(e, name, &p->dst, PROTO_QUIC, origin);
	} else if (IsTLSHandshakeFull(e->qdefrag + hoff, hlen)) {
		quic_session_stop(s, QUIC_DEAD);
		e->quic_dead++;
	}
}

static void quic_input(engine *e, const packet *p, int origin, uint64_t now)
{
	if (!portset_has(&e->cfg.quic, p->dport))
		return;
	const uint8_t *d = p->payload;
	size_t len = p->payload_len, off = 0;
	while (len - off >= 128 && IsQUICInitial(d + off, len - off)) {
		size_t plen;
		if (!initial_len(d + off, len - off, &plen) || !plen)
			break;
		quic_packet(e, d + off, plen, p, origin, now);
		off += plen;
	}
}

// метка пакета: адрес назначения, порт и seq сегмента либо DCID квика
static uint32_t packet_tag(const packet *p)
{
	uint32_t h = hash32((uint32_t)p->dport * 2654435761u);
	for (int i = 0; i < 16; i += 4)
		h = hash32(h ^ ld32(p->dst.b + i));
	if (p->proto == 6) {
		if (!p->payload_len)
			return 0;
		h = hash32(h ^ p->tcp_seq);
	} else {
		quic_cid_t cid;
		if (!QUICExtractDCID(p->payload, p->payload_len, &cid))
			return 0;
		for (int i = 0; i < cid.len; i++)
			h = hash32(h ^ (cid.cid[i] + (uint32_t)i * 31u));
	}
	return h | 1;
}

void engine_input(engine *e, const uint8_t *buf, size_t len, uint16_t protocol, int pkttype)
{
	packet p;
	e->pkts++;
	if (!packet_parse(&p, buf, len, protocol)) {
		e->parse_fail++;
		return;
	}
	if (!e->cfg.capture_local_dst && locals_has(e->local_addrs, &p.dst)) {
		e->local_dst++;
		return;
	}
	int origin = pkttype == PACKET_OUTGOING ? ORIGIN_ROUTER : ORIGIN_LAN;
	uint64_t now = now_ms();
	uint32_t tag = packet_tag(&p);
	if (tag) {
		seen_slot *s = &e->seen[tag & (SEEN_SLOTS - 1)];
		if (origin == ORIGIN_ROUTER) {
			// транзит клиента читается второй раз на исходящем интерфейсе, но
			// порядок доставки в сокеты не гарантирован: с неизвестным тегом пакет
			// держится в отложенной очереди, пока LAN не подтвердит или не истечёт срок
			if (s->tag == tag && (uint32_t)now - s->ms < SEEN_TTL_MS) {
				e->dups++;
				return;
			}
			for (int i = 0; i < DEFER_MAX; i++)
				if (!e->defer_len[i]) {
					e->defer_tag[i] = tag;
					e->defer_ms[i] = now;
					e->defer_proto[i] = protocol;
					memcpy(e->defer + (size_t)i * DEFER_BUF, buf, len < DEFER_BUF ? len : DEFER_BUF);
					e->defer_len[i] = (uint16_t)(len < DEFER_BUF ? len : DEFER_BUF);
					return;
				}
		} else {
			s->tag = tag;
			s->ms = (uint32_t)now;
		}
	}
	engine_pkt(e, &p, origin, now);
}

void engine_pkt(engine *e, const packet *p, int origin, uint64_t now)
{
	if (p->proto == 6)
		tcp_input(e, p, origin, now);
	else
		quic_input(e, p, origin, now);
}

// созревшие пакеты очереди: транзит отбрасывается, остальное разбирается как своё
void engine_defer(engine *e, uint64_t now)
{
	for (int i = 0; i < DEFER_MAX; i++) {
		if (!e->defer_len[i] || now - e->defer_ms[i] < DEFER_MS)
			continue;
		size_t len = e->defer_len[i];
		uint16_t protocol = e->defer_proto[i];
		const uint8_t *buf = e->defer + (size_t)i * DEFER_BUF;
		seen_slot *s = &e->seen[e->defer_tag[i] & (SEEN_SLOTS - 1)];
		if (s->tag == e->defer_tag[i] && (uint32_t)now - s->ms < SEEN_TTL_MS)
			e->dups++;
		else {
			packet p;
			if (packet_parse(&p, buf, len, protocol))
				engine_pkt(e, &p, ORIGIN_ROUTER, now);
			else
				e->parse_fail++;
		}
		e->defer_len[i] = 0;
	}
}

void engine_tick(engine *e, uint64_t now)
{
	flowtab_expire(&e->flows, now);
	quictab_expire(&e->quic, now);
	table_expire(e->tbl);
}
