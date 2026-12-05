# Third party notices

sniq is licensed under GPL-3.0-or-later (see LICENSE). Parts of its source
tree come from other projects and keep their original licenses. This file
lists them. Binary distributions must reproduce this text.

## zapret2

Source: https://github.com/bol-van/zapret2, version v1.0.8, files
`nfq2/protocol.c`, `nfq2/helpers.c` and `nfq2/crypto/*`.

License: MIT, Copyright (c) 2016-2026 bol-van.
Full text: `LICENSES/MIT-zapret2.txt`.

Used in sniq:

- `src/zapret2/tls.c`: TLS record and ClientHello parsing, server name
  extraction.
- `src/zapret2/http.c`: HTTP request line and Host header parsing.
- `src/zapret2/quic_dissect.c`: QUIC Initial packet recognition, key
  derivation, decryption and CRYPTO frame reassembly.
- `src/zapret2/helpers.c`: byte order helpers and `strncasestr`.
- `src/zapret2/crypto/aes-gcm.c`, `src/zapret2/crypto/aes-gcm.h`.

The first four files are extracts with small changes, marked at the top of
each file. `aes-gcm.c` and `aes-gcm.h` are unmodified.

## GRC AES and GCM

Files `src/zapret2/crypto/aes.c`, `aes.h`, `gcm.c`, `gcm.h` by Steven M.
Gibson of GRC.com, taken from zapret2 unchanged.

They are placed in the public domain by their author. The statement is
reproduced verbatim in `LICENSES/GRC-AES-GCM.txt`.

## IETF Trust SHA, HMAC and HKDF (RFC 6234)

Files `src/zapret2/crypto/sha.h`, `sha-private.h`, `sha224-256.c`, `usha.c`,
`hmac.c`, `hkdf.c`, taken from zapret2 unchanged.

Copyright (c) 2011 IETF Trust and the persons identified as authors of the
code. All rights reserved. The license terms and disclaimer are reproduced
verbatim in `LICENSES/IETF-RFC6234.txt`.

Redistributions of source code must retain the copyright notice, the list of
conditions and the disclaimer. Redistributions in binary form must reproduce
them in the documentation or other materials provided with the distribution.
