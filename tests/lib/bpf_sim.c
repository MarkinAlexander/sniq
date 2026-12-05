#include "bpf_sim.h"

#include <linux/if_packet.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#define STEPS_MAX 100000

static bool load(uint32_t *a, int size, uint64_t offset, const uint8_t *pkt, size_t plen, uint32_t pkttype, uint32_t mark, uint16_t protocol)
{
	uint32_t off = (uint32_t)offset;
	if (off >= (uint32_t)SKF_AD_OFF) {
		switch (off) {
		case (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL):
			*a = protocol;
			break;
		case (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE):
			*a = pkttype;
			break;
		case (uint32_t)(SKF_AD_OFF + SKF_AD_MARK):
			*a = mark;
			break;
		default:
			return false;
		}
		return true;
	}
	uint64_t width = size == BPF_W ? 4 : size == BPF_H ? 2 : 1;
	if (offset + width > plen)
		return false;
	uint32_t v = 0;
	for (uint64_t i = 0; i < width; i++)
		v = v << 8 | pkt[offset + i];
	*a = v;
	return true;
}

uint32_t bpf_sim(const struct sock_filter *prog, unsigned len, const uint8_t *pkt, size_t plen, uint32_t pkttype, uint32_t mark, uint16_t protocol)
{
	uint32_t a = 0, x = 0, mem[16] = { 0 };
	static int trace = -1;
	if (trace < 0)
		trace = getenv("BPF_SIM_TRACE") != NULL;
	for (unsigned pc = 0, steps = 0; pc < len && steps++ < STEPS_MAX; pc++) {
		struct sock_filter i = prog[pc];
		uint16_t cls = BPF_CLASS(i.code);
		if (trace)
			fprintf(stderr, "%3u code=%04x jt=%u jf=%u k=%08x A=%08x X=%08x\n", pc, i.code, i.jt, i.jf, i.k, a, x);
		if (cls == BPF_LD || cls == BPF_LDX) {
			uint32_t *dst = cls == BPF_LD ? &a : &x;
			switch (BPF_MODE(i.code)) {
			case BPF_IMM:
				*dst = i.k;
				break;
			case BPF_ABS:
			case BPF_IND: {
				uint64_t off = i.k;
				if (BPF_MODE(i.code) == BPF_IND)
					off += x;
				if (!load(dst, BPF_SIZE(i.code), off, pkt, plen, pkttype, mark, protocol))
					return 0;
				break;
			}
			case BPF_MEM:
				if (i.k >= 16)
					return 0;
				*dst = mem[i.k];
				break;
			case BPF_LEN:
				*dst = (uint32_t)plen;
				break;
			case BPF_MSH:
				if (i.k + x >= plen)
					return 0;
				*dst = (uint32_t)(pkt[i.k + x] & 0x0f) << 2;
				break;
			default:
				return 0;
			}
		} else if (cls == BPF_ST || cls == BPF_STX) {
			if (i.k >= 16)
				return 0;
			mem[i.k] = cls == BPF_ST ? a : x;
		} else if (cls == BPF_ALU) {
			uint64_t v = BPF_SRC(i.code) == BPF_X ? x : i.k;
			switch (BPF_OP(i.code)) {
			case BPF_ADD: a += (uint32_t)v; break;
			case BPF_SUB: a -= (uint32_t)v; break;
			case BPF_MUL: a *= (uint32_t)v; break;
			case BPF_DIV: if (!v) return 0; a /= (uint32_t)v; break;
			case BPF_MOD: if (!v) return 0; a %= (uint32_t)v; break;
			case BPF_AND: a &= (uint32_t)v; break;
			case BPF_OR: a |= (uint32_t)v; break;
			case BPF_XOR: a ^= (uint32_t)v; break;
			case BPF_LSH: a <<= v < 32 ? v : 32; break;
			case BPF_RSH: a >>= v < 32 ? v : 32; break;
			case BPF_NEG: a = 0u - a; break;
			default: return 0;
			}
		} else if (cls == BPF_JMP) {
			if (BPF_OP(i.code) == BPF_JA) {
				pc += i.k;
				continue;
			}
			uint32_t v = BPF_SRC(i.code) == BPF_X ? x : i.k;
			bool cond;
			switch (BPF_OP(i.code)) {
			case BPF_JEQ: cond = a == v; break;
			case BPF_JGT: cond = a > v; break;
			case BPF_JGE: cond = a >= v; break;
			case BPF_JSET: cond = (a & v) != 0; break;
			default: return 0;
			}
			pc += cond ? i.jt : i.jf;
		} else if (cls == BPF_RET) {
			return BPF_RVAL(i.code) == BPF_K ? i.k : BPF_RVAL(i.code) == BPF_X ? x : a;
		} else if (cls == BPF_MISC) {
			if (BPF_MISCOP(i.code) == BPF_TAX)
				x = a;
			else
				a = x;
		} else
			return 0;
	}
	return 0;
}
