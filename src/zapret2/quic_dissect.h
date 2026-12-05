#ifndef SNIQ_ZAPRET2_QUIC_DISSECT_H
#define SNIQ_ZAPRET2_QUIC_DISSECT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define QUIC_MAX_CID_LENGTH 20

typedef struct
{
	uint8_t len;
	uint8_t cid[QUIC_MAX_CID_LENGTH];
} quic_cid_t;

bool IsQUICCryptoHello(const uint8_t *data, size_t len, size_t *hello_offset, size_t *hello_len);
uint8_t QUICDraftVersion(uint32_t version);
bool QUICIsLongHeader(const uint8_t *data, size_t len);
uint32_t QUICExtractVersion(const uint8_t *data, size_t len);
bool QUICExtractDCID(const uint8_t *data, size_t len, quic_cid_t *cid);
bool QUICDecryptInitial(const uint8_t *data, size_t data_len, uint8_t *clean, size_t *clean_len);
bool QUICDefragCrypto(const uint8_t *clean, size_t clean_len, uint8_t *defrag, size_t *defrag_len, bool *bFull);
bool IsQUICInitial(const uint8_t *data, size_t len);

#endif
