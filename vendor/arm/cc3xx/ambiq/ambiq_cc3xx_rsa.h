/*
 * Copyright (c) 2026, Ambiq Micro, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/** @file ambiq_cc3xx_rsa.h
 *
 * Low-level RSA primitives on the CryptoCell-312 PKA engine.
 *
 * This is an Ambiq extension to the TrustedFirmware cc3xx driver, which has no
 * RSA support of its own.
 *
 * All multi-precision values are big-endian octet strings, as they appear in
 * PKCS#1 DER and in PSA key buffers.
 *
 * Engine constraints (verified against cc3xx_pka.c at 3a93566):
 *   - cc3xx_lowlevel_pka_init() asserts an operation size <= 256 bytes, so
 *     these routines support moduli up to 2048 bits.
 *   - The PKA register file holds 17 general-purpose registers at that size,
 *     with LIFO-only freeing and no spilling.
 *   - The caller must hold the CC312 power domain (see ambiq_psa_crypto.h) and
 *     must not use the PKA engine concurrently; the driver is single-context.
 */

#ifndef AMBIQ_CC3XX_RSA_H
#define AMBIQ_CC3XX_RSA_H

#include <stddef.h>
#include <stdint.h>

#include "cc3xx_error.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest modulus these routines accept, in bits (PKA operation-size cap). */
#define AMBIQ_CC3XX_RSA_MAX_KEY_BITS  2048
#define AMBIQ_CC3XX_RSA_MAX_KEY_BYTES (AMBIQ_CC3XX_RSA_MAX_KEY_BITS / 8)

/**
 * @brief  RSA public operation: out = in^e mod n.
 *
 * Used for signature verification (RSAVP1) and encryption (RSAEP). No secret
 * material is involved, so no blinding or countermeasures are applied.
 *
 * @param[in]  n        Modulus, big-endian.
 * @param[in]  n_len    Length of @p n in bytes (<= AMBIQ_CC3XX_RSA_MAX_KEY_BYTES).
 * @param[in]  e        Public exponent, big-endian.
 * @param[in]  e_len    Length of @p e in bytes.
 * @param[in]  in       Base, big-endian. Must be strictly less than @p n.
 * @param[in]  in_len   Length of @p in in bytes.
 * @param[out] out      Result, big-endian, left-padded to @p out_len.
 * @param[in]  out_len  Length of @p out; must be exactly @p n_len.
 *
 * @return CC3XX_ERR_SUCCESS, or
 *         CC3XX_ERR_NOT_IMPLEMENTED   if the modulus exceeds the PKA cap,
 *         CC3XX_ERR_INVALID_DATA      if in >= n, in == 0, or a length is bad.
 */
cc3xx_err_t ambiq_cc3xx_rsa_public(const uint8_t *n, size_t n_len,
                                   const uint8_t *e, size_t e_len,
                                   const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t out_len);

/**
 * @brief  RSA private operation: out = in^d mod n.
 *
 * Used for signature generation (RSASP1). The base is blinded with a random
 * r (in * r^e) before the exponentiation and unblinded afterwards, and the
 * result is checked with the public exponent (out^e == in) before it is
 * released, so a faulted computation never leaves the function.
 *
 * @param[in]  n        Modulus, big-endian.
 * @param[in]  n_len    Length of @p n in bytes (<= AMBIQ_CC3XX_RSA_MAX_KEY_BYTES).
 * @param[in]  e        Public exponent, big-endian.
 * @param[in]  e_len    Length of @p e in bytes.
 * @param[in]  d        Private exponent, big-endian.
 * @param[in]  d_len    Length of @p d in bytes.
 * @param[in]  in       Base, big-endian. Must be strictly less than @p n.
 * @param[in]  in_len   Length of @p in in bytes.
 * @param[out] out      Result, big-endian, left-padded to @p out_len.
 * @param[in]  out_len  Length of @p out; must be exactly @p n_len.
 *
 * @return CC3XX_ERR_SUCCESS, or
 *         CC3XX_ERR_NOT_IMPLEMENTED   if the modulus exceeds the PKA cap,
 *         CC3XX_ERR_INVALID_DATA      if in >= n, in == 0, or a length is bad,
 *         CC3XX_ERR_FAULT_DETECTED    if the result does not verify,
 *         or an RNG error.
 */
cc3xx_err_t ambiq_cc3xx_rsa_private(const uint8_t *n, size_t n_len,
                                    const uint8_t *e, size_t e_len,
                                    const uint8_t *d, size_t d_len,
                                    const uint8_t *in, size_t in_len,
                                    uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* AMBIQ_CC3XX_RSA_H */
