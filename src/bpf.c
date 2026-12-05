#include "bpf.h"

#include <linux/if_packet.h>
#include <stdlib.h>

enum { L_REJECT, L_TLS, L_HTTP, L_QUIC, L_TCP, L_UDP, L_IP6, L_MERGE, L_SYN, L_PORTS, L_TAG, L_L3, L_COUNT };
#define MAX_FIX 64

enum { M_PROTO, M_L4, M_TOTLEN, M_DPORT, M_SHIFT };
enum { F_JT, F_JF, F_K };

typedef struct {
	struct sock_filter *ins;
	size_t n, cap;
	size_t label[L_COUNT];
	size_t fix[L_COUNT][MAX_FIX];
	size_t nfix[L_COUNT];
	bool failed;
} bgen;

static void emit(bgen *g, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k)
{
	if (g->n == g->cap) {
		size_t nc = g->cap ? g->cap * 2 : 256;
		void *p = realloc(g->ins, nc * sizeof *g->ins);
		if (!p) {
			g->failed = true;
			return;
		}
		g->ins = p;
		g->cap = nc;
	}
	g->ins[g->n++] = (struct sock_filter){ code, jt, jf, k };
}

static uint32_t offset(bgen *g, int label, size_t at, int field)
{
	uint32_t off = (uint32_t)(g->label[label] - at - 1);
	if (off > 255 && field != F_K)
		g->failed = true;
	return off;
}

static uint32_t arm(bgen *g, int label, size_t at, int field)
{
	if (g->label[label])
		return offset(g, label, at, field);
	if (g->nfix[label] < MAX_FIX)
		g->fix[label][g->nfix[label]++] = at * 3 + (size_t)field;
	return 0;
}

static void jump(bgen *g, uint16_t op, uint32_t k, int jt, int jf)
{
	size_t at = g->n;
	// у безусловного перехода смещение лежит в k, а не в jt/jf
	if (op == BPF_JA) {
		emit(g, BPF_JMP | op | BPF_K, 0, 0, arm(g, jt, at, F_K));
		return;
	}
	uint8_t a = jt >= 0 ? (uint8_t)arm(g, jt, at, F_JT) : 0, b = jf >= 0 ? (uint8_t)arm(g, jf, at, F_JF) : 0;
	emit(g, BPF_JMP | op | BPF_K, a, b, k);
}

static void label(bgen *g, int l)
{
	g->label[l] = g->n;
}

static void ret(bgen *g, uint32_t k)
{
	emit(g, BPF_RET | BPF_K, 0, 0, k);
}

static void port_list(bgen *g, const portset *ps, int accept)
{
	for (int i = 0; i < ps->n; i++)
		jump(g, BPF_JEQ, ps->v[i], accept, -1);
}

// полная длина датаграммы берётся из заголовка IP: кадр может нести хвостовую
// набивку до 60 байт, а укороченный кадр остаётся без разбора
static void total_len(bgen *g, int off, int add)
{
	emit(g, BPF_LD | BPF_H | BPF_IND, 0, 0, (uint32_t)off);
	if (add)
		emit(g, BPF_ALU | BPF_ADD | BPF_K, 0, 0, (uint32_t)add);
	emit(g, BPF_ST, 0, 0, M_TOTLEN);
	emit(g, BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
	emit(g, BPF_LDX | BPF_MEM | BPF_W, 0, 0, M_SHIFT);
	emit(g, BPF_ALU | BPF_SUB | BPF_X, 0, 0, 0);
	emit(g, BPF_LDX | BPF_MEM | BPF_W, 0, 0, M_TOTLEN);
	emit(g, BPF_ALU | BPF_SUB | BPF_X, 0, 0, 0);
	// сравнения в BPF беззнаковые, отрицательная разность видна по знаковому биту
	jump(g, BPF_JSET, 0x80000000u, L_REJECT, -1);
	emit(g, BPF_LDX | BPF_MEM | BPF_W, 0, 0, M_SHIFT);
}

struct sock_fprog bpf_build(const bpf_spec *s)
{
	bgen g = { 0 };
	emit(&g, BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE));
	jump(&g, BPF_JEQ, (uint32_t)s->pkttype, -1, L_REJECT);
	if (s->skip_mask) {
		emit(&g, BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)(SKF_AD_OFF + SKF_AD_MARK));
		emit(&g, BPF_ALU | BPF_AND | BPF_K, 0, 0, s->skip_mask);
		jump(&g, BPF_JEQ, s->skip_value, L_REJECT, -1);
	}
	// тег VLAN в буфере остаётся без TPID (TCI, ethertype, IP) на старых ядрах,
	// новые снимают его сами, но ethertype при этом приходит битый: верим версии в заголовке
	emit(&g, BPF_LDX | BPF_IMM | BPF_W, 0, 0, 0);
	emit(&g, BPF_STX, 0, 0, M_SHIFT);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
	emit(&g, BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4);
	jump(&g, BPF_JEQ, 4, L_L3, -1);
	jump(&g, BPF_JEQ, 6, L_L3, -1);
	emit(&g, BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL));
	jump(&g, BPF_JEQ, 0x8100, L_TAG, -1);
	jump(&g, BPF_JEQ, 0x88a8, L_TAG, -1);
	ret(&g, 0);
	label(&g, L_TAG);
	emit(&g, BPF_LDX | BPF_IMM | BPF_W, 0, 0, 4);
	emit(&g, BPF_STX, 0, 0, M_SHIFT);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
	emit(&g, BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4);
	jump(&g, BPF_JEQ, 4, L_L3, -1);
	jump(&g, BPF_JEQ, 6, L_L3, -1);
	ret(&g, 0);
	label(&g, L_L3);
	jump(&g, BPF_JEQ, 6, L_IP6, -1);
	emit(&g, BPF_LD | BPF_H | BPF_IND, 0, 0, 6);
	emit(&g, BPF_ALU | BPF_AND | BPF_K, 0, 0, 0x1fff);
	jump(&g, BPF_JEQ, 0, -1, L_REJECT);
	total_len(&g, 2, 0);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 9);
	emit(&g, BPF_ST, 0, 0, M_PROTO);
	emit(&g, BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0);
	emit(&g, BPF_LD | BPF_MEM, 0, 0, M_SHIFT);
	emit(&g, BPF_ALU | BPF_ADD | BPF_X, 0, 0, 0);
	emit(&g, BPF_MISC | BPF_TAX, 0, 0, 0);
	jump(&g, BPF_JA, 0, L_MERGE, -1);
	label(&g, L_IP6);
	total_len(&g, 4, 40);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 6);
	emit(&g, BPF_ST, 0, 0, M_PROTO);
	emit(&g, BPF_LD | BPF_MEM, 0, 0, M_SHIFT);
	emit(&g, BPF_ALU | BPF_ADD | BPF_K, 0, 0, 40);
	emit(&g, BPF_MISC | BPF_TAX, 0, 0, 0);
	label(&g, L_MERGE);
	emit(&g, BPF_MISC | BPF_TXA, 0, 0, 0);
	emit(&g, BPF_ST, 0, 0, M_L4);
	emit(&g, BPF_LD | BPF_MEM, 0, 0, M_PROTO);
	jump(&g, BPF_JEQ, 6, L_TCP, -1);
	jump(&g, BPF_JEQ, 17, L_UDP, -1);
	ret(&g, 0);
	label(&g, L_TCP);
	emit(&g, BPF_LD | BPF_H | BPF_IND, 0, 0, 2);
	emit(&g, BPF_ST, 0, 0, M_DPORT);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 12);
	emit(&g, BPF_ALU | BPF_AND | BPF_K, 0, 0, 0xf0);
	emit(&g, BPF_ALU | BPF_RSH | BPF_K, 0, 0, 2);
	emit(&g, BPF_MISC | BPF_TAX, 0, 0, 0);
	emit(&g, BPF_LD | BPF_MEM, 0, 0, M_TOTLEN);
	emit(&g, BPF_ALU | BPF_SUB | BPF_X, 0, 0, 0);
	emit(&g, BPF_MISC | BPF_TAX, 0, 0, 0);
	emit(&g, BPF_LD | BPF_MEM, 0, 0, M_L4);
	emit(&g, BPF_ALU | BPF_SUB | BPF_X, 0, 0, 0);
	jump(&g, BPF_JEQ, 0, L_SYN, -1);
	jump(&g, BPF_JA, 0, L_PORTS, -1);
	label(&g, L_SYN);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 13);
	emit(&g, BPF_ALU | BPF_AND | BPF_K, 0, 0, 0x12);
	jump(&g, BPF_JEQ, 0x02, -1, L_REJECT);
	label(&g, L_PORTS);
	emit(&g, BPF_LD | BPF_MEM, 0, 0, M_DPORT);
	port_list(&g, s->tls, L_TLS);
	port_list(&g, s->http, L_HTTP);
	ret(&g, 0);
	label(&g, L_TLS);
	ret(&g, 0xffffffffu);
	label(&g, L_HTTP);
	ret(&g, 0xffffffffu);
	label(&g, L_UDP);
	emit(&g, BPF_LD | BPF_H | BPF_IND, 0, 0, 2);
	emit(&g, BPF_ST, 0, 0, M_DPORT);
	emit(&g, BPF_LD | BPF_H | BPF_IND, 0, 0, 4);
	jump(&g, BPF_JGE, 136, -1, L_REJECT);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 8);
	emit(&g, BPF_ALU | BPF_AND | BPF_K, 0, 0, 0xc0);
	jump(&g, BPF_JEQ, 0xc0, -1, L_REJECT);
	emit(&g, BPF_LD | BPF_B | BPF_IND, 0, 0, 8);
	emit(&g, BPF_ALU | BPF_AND | BPF_K, 0, 0, 0x30);
	jump(&g, BPF_JEQ, 0, -1, L_REJECT);
	emit(&g, BPF_LD | BPF_W | BPF_IND, 0, 0, 9);
	jump(&g, BPF_JEQ, 0, L_REJECT, -1);
	emit(&g, BPF_LD | BPF_MEM, 0, 0, M_DPORT);
	port_list(&g, s->quic, L_QUIC);
	ret(&g, 0);
	label(&g, L_QUIC);
	ret(&g, 0xffffffffu);
	label(&g, L_REJECT);
	ret(&g, 0);
	for (int l = 0; l < L_COUNT; l++)
		for (size_t i = 0; i < g.nfix[l]; i++) {
			size_t at = g.fix[l][i] / 3;
			int field = (int)(g.fix[l][i] % 3);
			uint32_t off = offset(&g, l, at, field);
			if (field == F_K)
				g.ins[at].k = off;
			else if (field == F_JT)
				g.ins[at].jt = (uint8_t)off;
			else
				g.ins[at].jf = (uint8_t)off;
		}
	struct sock_fprog prog = { (unsigned short)g.n, g.ins };
	if (g.failed || g.n > 4096) {
		bpf_free(prog);
		prog.filter = NULL;
		prog.len = 0;
	}
	return prog;
}

void bpf_free(struct sock_fprog prog)
{
	free(prog.filter);
}
