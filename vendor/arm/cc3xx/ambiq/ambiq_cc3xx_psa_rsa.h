/*
 * Copyright (c) 2026, Ambiq Micro, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/** @file ambiq_cc3xx_psa_rsa.h
 *
 * PSA driver entry points for RSA on the CryptoCell-312 PKA engine.
 *
 *
 * Implemented:
 *   - RSASSA-PKCS1-v1_5 sign and verify (PSA_ALG_RSA_PKCS1V15_SIGN, incl. _RAW)
 *   - RSASSA-PSS sign and verify        (PSA_ALG_RSA_PSS, PSA_ALG_RSA_PSS_ANY_SALT)
 * Not implemented: encrypt, decrypt.
 *
 * Constraints: moduli up to 2048 bits (PKA operation-size cap) and hashes the
 * CC312 implements (SHA-1/224/256). Anything else returns
 * PSA_ERROR_NOT_SUPPORTED.
 */

#ifndef AMBIQ_CC3XX_PSA_RSA_H
#define AMBIQ_CC3XX_PSA_RSA_H

#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief  PSA driver entry point: verify an RSA signature over a hash.
 *
 * Signature matches the PSA transparent-driver verify_hash entry point.
 *
 * @param[in] attributes        Key attributes (type/bits).
 * @param[in] key_buffer        Key material in PSA export format: DER
 *                              RSAPublicKey for PSA_KEY_TYPE_RSA_PUBLIC_KEY,
 *                              DER PKCS#1 RSAPrivateKey for a key pair (only
 *                              n and e are read).
 * @param[in] key_buffer_size   Size of @p key_buffer in bytes.
 * @param[in] alg               PSA_ALG_RSA_PKCS1V15_SIGN(hash),
 *                              PSA_ALG_RSA_PKCS1V15_SIGN_RAW, PSA_ALG_RSA_PSS(hash)
 *                              or PSA_ALG_RSA_PSS_ANY_SALT(hash).
 * @param[in] hash              Message hash (or raw value for _SIGN_RAW).
 * @param[in] hash_length       Length of @p hash.
 * @param[in] signature         Signature to verify.
 * @param[in] signature_length  Length of @p signature; must equal the modulus size.
 *
 * @return PSA_SUCCESS if the signature is valid,
 *         PSA_ERROR_INVALID_SIGNATURE if it is not,
 *         PSA_ERROR_NOT_SUPPORTED to defer to the software fallback,
 *         or another PSA error.
 */
psa_status_t ambiq_cc3xx_rsa_verify_hash(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *hash, size_t hash_length,
    const uint8_t *signature, size_t signature_length);

/**
 * @brief  PSA driver entry point: sign a hash with an RSA private key.
 *
 * Signature matches the PSA transparent-driver sign_hash entry point.
 *
 * @param[in]  attributes        Key attributes (type/bits).
 * @param[in]  key_buffer        DER PKCS#1 RSAPrivateKey (n, e and d are read).
 * @param[in]  key_buffer_size   Size of @p key_buffer in bytes.
 * @param[in]  alg               PSA_ALG_RSA_PKCS1V15_SIGN(hash),
 *                               PSA_ALG_RSA_PKCS1V15_SIGN_RAW, PSA_ALG_RSA_PSS(hash)
 *                               or PSA_ALG_RSA_PSS_ANY_SALT(hash).
 * @param[in]  hash              Message hash (or raw value for _SIGN_RAW).
 * @param[in]  hash_length       Length of @p hash.
 * @param[out] signature         Signature output.
 * @param[in]  signature_size    Size of @p signature in bytes.
 * @param[out] signature_length  Length written; the modulus size on success.
 *
 * @return PSA_SUCCESS,
 *         PSA_ERROR_BUFFER_TOO_SMALL if @p signature_size is below the modulus size,
 *         PSA_ERROR_NOT_SUPPORTED for keys or hashes the CC312 does not cover,
 *         or another PSA error.
 */
psa_status_t ambiq_cc3xx_rsa_sign_hash(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *hash, size_t hash_length,
    uint8_t *signature, size_t signature_size, size_t *signature_length);

#ifdef __cplusplus
}
#endif

#endif /* AMBIQ_CC3XX_PSA_RSA_H */
