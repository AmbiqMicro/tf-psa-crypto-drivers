/*
 * Copyright (c) 2026, Ambiq Micro, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ambiq_cc3xx_psa_rsa.h"
#include "ambiq_cc3xx_rsa.h"

#include <string.h>

#include "cc3xx_psa_hash.h"
#include "cc3xx_rng.h"
#include "cc3xx_stdlib.h"

/*
 * A minimal read-only DER walker is used instead of mbedtls_asn1_*: the driver
 * must stay self-contained (no other cc3xx source references mbedtls symbols),
 * and the eventual endgame of claiming RSA key-type acceleration would remove
 * the builtin ASN.1 module from the build entirely.
 */

/** Cursor over a DER buffer. */
typedef struct {
    const uint8_t *p;
    const uint8_t *end;
} der_cursor_t;

/** A parsed non-negative DER INTEGER, leading 0x00 sign byte stripped. */
typedef struct {
    const uint8_t *p;
    size_t len;
} der_int_t;

#define DER_TAG_INTEGER  0x02
#define DER_TAG_SEQUENCE 0x30

/*
 * Read a tag and definite length. Only the short form and the 0x81/0x82 long
 * forms are accepted (enough for any RSA key), lengths must be minimally
 * encoded, and the content must fit inside the buffer. Indefinite-length and
 * over-long forms are rejected outright: this parser is fed attacker-supplied
 * key material.
 */
static psa_status_t
der_read_tlv(der_cursor_t *cur, uint8_t expected_tag, der_cursor_t *content)
{
    size_t len;

    if ((size_t)(cur->end - cur->p) < 2u) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (*cur->p++ != expected_tag) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    uint8_t first = *cur->p++;

    if (first < 0x80u) {
        len = first;
    } else if (first == 0x81u) {
        if ((size_t)(cur->end - cur->p) < 1u) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        len = *cur->p++;
        if (len < 0x80u) {
            return PSA_ERROR_INVALID_ARGUMENT;   /* not minimal */
        }
    } else if (first == 0x82u) {
        if ((size_t)(cur->end - cur->p) < 2u) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        len = ((size_t)cur->p[0] << 8) | (size_t)cur->p[1];
        cur->p += 2;
        if (len <= 0xFFu) {
            return PSA_ERROR_INVALID_ARGUMENT;   /* not minimal */
        }
    } else {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (len > (size_t)(cur->end - cur->p)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    content->p = cur->p;
    content->end = cur->p + len;
    cur->p += len;

    return PSA_SUCCESS;
}

/* Read a non-negative INTEGER, rejecting negative and non-minimal encodings. */
static psa_status_t
der_read_integer(der_cursor_t *cur, der_int_t *out)
{
    der_cursor_t content;
    psa_status_t status = der_read_tlv(cur, DER_TAG_INTEGER, &content);

    if (status != PSA_SUCCESS) {
        return status;
    }

    size_t len = (size_t)(content.end - content.p);
    const uint8_t *p = content.p;

    if (len == 0u) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if ((p[0] & 0x80u) != 0u) {
        return PSA_ERROR_INVALID_ARGUMENT;       /* negative */
    }
    if ((p[0] == 0x00u) && (len > 1u) && ((p[1] & 0x80u) == 0u)) {
        return PSA_ERROR_INVALID_ARGUMENT;       /* non-minimal padding */
    }
    if ((p[0] == 0x00u) && (len > 1u)) {
        p++;                                     /* strip the sign byte */
        len--;
    }

    out->p = p;
    out->len = len;

    return PSA_SUCCESS;
}

/*
 * Extract the modulus and public exponent from a PSA RSA key buffer.
 *
 * PSA_KEY_TYPE_RSA_PUBLIC_KEY -> RSAPublicKey  ::= SEQUENCE { n, e }
 * PSA_KEY_TYPE_RSA_KEY_PAIR   -> RSAPrivateKey ::= SEQUENCE { version, n, e, ... }
 */
static psa_status_t
rsa_parse_public_parts(psa_key_type_t type,
                       const uint8_t *key_buffer, size_t key_buffer_size,
                       der_int_t *n, der_int_t *e)
{
    der_cursor_t cur = { key_buffer, key_buffer + key_buffer_size };
    der_cursor_t seq;
    psa_status_t status;

    status = der_read_tlv(&cur, DER_TAG_SEQUENCE, &seq);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (type == PSA_KEY_TYPE_RSA_KEY_PAIR) {
        der_int_t version;
        status = der_read_integer(&seq, &version);
        if (status != PSA_SUCCESS) {
            return status;
        }
    }

    status = der_read_integer(&seq, n);
    if (status != PSA_SUCCESS) {
        return status;
    }

    return der_read_integer(&seq, e);
}

/*
 * Extract n, e and d from a PSA RSA key pair buffer:
 * RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dP, dQ, qInv }
 */
static psa_status_t
rsa_parse_private_parts(const uint8_t *key_buffer, size_t key_buffer_size,
                        der_int_t *n, der_int_t *e, der_int_t *d)
{
    der_cursor_t cur = { key_buffer, key_buffer + key_buffer_size };
    der_cursor_t seq;
    der_int_t version;
    psa_status_t status;

    status = der_read_tlv(&cur, DER_TAG_SEQUENCE, &seq);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = der_read_integer(&seq, &version);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = der_read_integer(&seq, n);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = der_read_integer(&seq, e);
    if (status != PSA_SUCCESS) {
        return status;
    }

    return der_read_integer(&seq, d);
}

/* Bit length of a big-endian octet string. */
static size_t
be_bit_length(const uint8_t *p, size_t len)
{
    size_t i = 0;

    while ((i < len) && (p[i] == 0u)) {
        i++;
    }
    if (i == len) {
        return 0u;
    }

    size_t bits = (len - i - 1u) * 8u;
    uint8_t top = p[i];

    while (top != 0u) {
        bits++;
        top >>= 1;
    }

    return bits;
}

/*
 * DigestInfo prefixes for EMSA-PKCS1-v1_5 (RFC 8017 section 9.2). These were
 * extracted from OpenSSL-generated signatures rather than transcribed, and are
 * covered by the on-target KAT.
 */
static const uint8_t digestinfo_sha1[] = {
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05,
    0x00, 0x04, 0x14
};
static const uint8_t digestinfo_sha224[] = {
    0x30, 0x2D, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1C
};
static const uint8_t digestinfo_sha256[] = {
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};
static const uint8_t digestinfo_sha384[] = {
    0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30
};
static const uint8_t digestinfo_sha512[] = {
    0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40
};

static psa_status_t
digestinfo_for_hash(psa_algorithm_t hash_alg,
                    const uint8_t **prefix, size_t *prefix_len,
                    size_t *hash_len)
{
    switch (hash_alg) {
    case PSA_ALG_SHA_1:
        *prefix = digestinfo_sha1;   *prefix_len = sizeof(digestinfo_sha1);   *hash_len = 20; break;
    case PSA_ALG_SHA_224:
        *prefix = digestinfo_sha224; *prefix_len = sizeof(digestinfo_sha224); *hash_len = 28; break;
    case PSA_ALG_SHA_256:
        *prefix = digestinfo_sha256; *prefix_len = sizeof(digestinfo_sha256); *hash_len = 32; break;
    case PSA_ALG_SHA_384:
        *prefix = digestinfo_sha384; *prefix_len = sizeof(digestinfo_sha384); *hash_len = 48; break;
    case PSA_ALG_SHA_512:
        *prefix = digestinfo_sha512; *prefix_len = sizeof(digestinfo_sha512); *hash_len = 64; break;
    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }

    return PSA_SUCCESS;
}

/*
 * EMSA-PKCS1-v1_5 check (RFC 8017 section 9.2):
 *   EM = 0x00 || 0x01 || PS || 0x00 || T,  PS = 0xFF..., |PS| >= 8
 * The comparison is a full-buffer accumulate so it does not leak where a
 * mismatch occurred (not strictly required for a public-key operation, but
 * cheap).
 */
static psa_status_t
emsa_pkcs1v15_check(const uint8_t *em, size_t em_len,
                    const uint8_t *t, size_t t_len)
{
    if (em_len < (t_len + 11u)) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }

    size_t ps_len = em_len - t_len - 3u;
    uint8_t diff = 0u;

    diff |= em[0] ^ 0x00u;
    diff |= em[1] ^ 0x01u;

    for (size_t i = 0; i < ps_len; i++) {
        diff |= em[2u + i] ^ 0xFFu;
    }

    diff |= em[2u + ps_len] ^ 0x00u;

    for (size_t i = 0; i < t_len; i++) {
        diff |= em[3u + ps_len + i] ^ t[i];
    }

    return (diff == 0u) ? PSA_SUCCESS : PSA_ERROR_INVALID_SIGNATURE;
}

/* MGF1 (RFC 8017 appendix B.2.1) over the CC312 hash engine. */
static psa_status_t
mgf1(psa_algorithm_t hash_alg, size_t hash_len,
     const uint8_t *seed, size_t seed_len,
     uint8_t *mask, size_t mask_len)
{
    /* seed_len is a hash length here (<= 32 for the supported algorithms). */
    uint8_t buf[32 + 4];
    uint8_t digest[64];
    size_t digest_len;
    size_t done = 0;
    uint32_t counter = 0;

    if (seed_len > (sizeof(buf) - 4u)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    memcpy(buf, seed, seed_len);

    while (done < mask_len) {
        buf[seed_len + 0u] = (uint8_t)(counter >> 24);
        buf[seed_len + 1u] = (uint8_t)(counter >> 16);
        buf[seed_len + 2u] = (uint8_t)(counter >> 8);
        buf[seed_len + 3u] = (uint8_t)counter;

        psa_status_t status = cc3xx_hash_compute(hash_alg, buf, seed_len + 4u,
                                                digest, sizeof(digest),
                                                &digest_len);
        if (status != PSA_SUCCESS) {
            return status;
        }
        if (digest_len != hash_len) {
            return PSA_ERROR_GENERIC_ERROR;
        }

        size_t chunk = mask_len - done;
        if (chunk > hash_len) {
            chunk = hash_len;
        }
        memcpy(mask + done, digest, chunk);

        done += chunk;
        counter++;
    }

    return PSA_SUCCESS;
}

/* EMSA-PSS-VERIFY (RFC 8017 section 9.1.2). */
static psa_status_t
emsa_pss_verify(psa_algorithm_t hash_alg, size_t hash_len, bool any_salt,
                const uint8_t *m_hash,
                const uint8_t *em, size_t em_len, size_t em_bits)
{
    uint8_t db[AMBIQ_CC3XX_RSA_MAX_KEY_BYTES];
    uint8_t mask[AMBIQ_CC3XX_RSA_MAX_KEY_BYTES];
    uint8_t mprime[8 + 64 + 64];
    uint8_t hprime[64];
    size_t hprime_len;
    psa_status_t status;

    if (em_len < (hash_len + 2u)) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    if (em[em_len - 1u] != 0xBCu) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }

    size_t db_len = em_len - hash_len - 1u;
    const uint8_t *h = em + db_len;

    /* The unused leading bits of the first maskedDB octet must be zero. */
    size_t unused_bits = (8u * em_len) - em_bits;
    if (unused_bits > 0u) {
        if ((em[0] & (uint8_t)(0xFFu << (8u - unused_bits))) != 0u) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
    }

    status = mgf1(hash_alg, hash_len, h, hash_len, mask, db_len);
    if (status != PSA_SUCCESS) {
        return status;
    }

    for (size_t i = 0; i < db_len; i++) {
        db[i] = em[i] ^ mask[i];
    }
    if (unused_bits > 0u) {
        db[0] &= (uint8_t)(0xFFu >> unused_bits);
    }

    /* DB = PS (zeros) || 0x01 || salt */
    size_t i = 0;
    while ((i < db_len) && (db[i] == 0x00u)) {
        i++;
    }
    if ((i == db_len) || (db[i] != 0x01u)) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }

    size_t salt_len = db_len - i - 1u;
    const uint8_t *salt = &db[i + 1u];

    /* PSA_ALG_RSA_PSS mandates saltLen == hLen; _ANY_SALT accepts what the
     * padding actually carries. */
    if (!any_salt && (salt_len != hash_len)) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    if (salt_len > 64u) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }

    /* M' = (0x)00 00 00 00 00 00 00 00 || mHash || salt */
    memset(mprime, 0, 8);
    memcpy(mprime + 8, m_hash, hash_len);
    memcpy(mprime + 8 + hash_len, salt, salt_len);

    status = cc3xx_hash_compute(hash_alg, mprime, 8u + hash_len + salt_len,
                                hprime, sizeof(hprime), &hprime_len);
    if (status != PSA_SUCCESS) {
        return status;
    }

    uint8_t diff = 0u;
    for (size_t k = 0; k < hash_len; k++) {
        diff |= h[k] ^ hprime[k];
    }

    return (diff == 0u) ? PSA_SUCCESS : PSA_ERROR_INVALID_SIGNATURE;
}

psa_status_t
ambiq_cc3xx_rsa_verify_hash(const psa_key_attributes_t *attributes,
                            const uint8_t *key_buffer, size_t key_buffer_size,
                            psa_algorithm_t alg,
                            const uint8_t *hash, size_t hash_length,
                            const uint8_t *signature, size_t signature_length)
{
    psa_key_type_t type = psa_get_key_type(attributes);
    der_int_t n, e;
    uint8_t em[AMBIQ_CC3XX_RSA_MAX_KEY_BYTES];
    psa_status_t status;

    if ((type != PSA_KEY_TYPE_RSA_PUBLIC_KEY) &&
        (type != PSA_KEY_TYPE_RSA_KEY_PAIR)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (!PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) && !PSA_ALG_IS_RSA_PSS(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    status = rsa_parse_public_parts(type, key_buffer, key_buffer_size, &n, &e);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /* Beyond the PKA operation-size cap, defer to software. */
    if (n.len > AMBIQ_CC3XX_RSA_MAX_KEY_BYTES) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (signature_length != n.len) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }

    size_t mod_bits = be_bit_length(n.p, n.len);
    if (mod_bits < 512u) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* RSAVP1: m = s^e mod n, on the PKA. A signature outside [1, n-1] is
     * rejected there and reported as an invalid signature here. */
    cc3xx_err_t err = ambiq_cc3xx_rsa_public(n.p, n.len, e.p, e.len,
                                             signature, signature_length,
                                             em, n.len);
    if (err == CC3XX_ERR_NOT_IMPLEMENTED) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (err != CC3XX_ERR_SUCCESS) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }

    if (PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg)) {
        psa_algorithm_t hash_alg = PSA_ALG_SIGN_GET_HASH(alg);

        if (hash_alg == 0u) {
            /* PSA_ALG_RSA_PKCS1V15_SIGN_RAW: T is the caller's buffer. */
            return emsa_pkcs1v15_check(em, n.len, hash, hash_length);
        }

        const uint8_t *prefix;
        size_t prefix_len, expected_hash_len;

        status = digestinfo_for_hash(hash_alg, &prefix, &prefix_len,
                                     &expected_hash_len);
        if (status != PSA_SUCCESS) {
            return status;
        }
        if (hash_length != expected_hash_len) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }

        /* T = DigestInfo prefix || H, checked in place against EM. */
        if (n.len < (prefix_len + hash_length + 11u)) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }

        uint8_t t[19 + 64];
        memcpy(t, prefix, prefix_len);
        memcpy(t + prefix_len, hash, hash_length);

        return emsa_pkcs1v15_check(em, n.len, t, prefix_len + hash_length);
    }

    /* PSS. The CC312 hash engine covers SHA-1/224/256; other hashes fall back
     * to software (MGF1 would otherwise need a software hash). */
    psa_algorithm_t hash_alg = PSA_ALG_SIGN_GET_HASH(alg);
    size_t hash_len;

    switch (hash_alg) {
    case PSA_ALG_SHA_1:   hash_len = 20; break;
    case PSA_ALG_SHA_224: hash_len = 28; break;
    case PSA_ALG_SHA_256: hash_len = 32; break;
    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (hash_length != hash_len) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* emBits = modBits - 1; when emLen < k the leading EM octets must be zero. */
    size_t em_bits = mod_bits - 1u;
    size_t em_len = (em_bits + 7u) / 8u;

    if (em_len > n.len) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    for (size_t i = 0; i < (n.len - em_len); i++) {
        if (em[i] != 0u) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
    }

    bool any_salt = PSA_ALG_IS_RSA_PSS_ANY_SALT(alg);

    return emsa_pss_verify(hash_alg, hash_len, any_salt, hash,
                           em + (n.len - em_len), em_len, em_bits);
}

/*
 * EMSA-PKCS1-v1_5 encoding (RFC 8017 section 9.2):
 *   EM = 0x00 || 0x01 || PS || 0x00 || T,  PS = 0xFF..., |PS| >= 8
 */
static psa_status_t
emsa_pkcs1v15_encode(uint8_t *em, size_t em_len,
                     const uint8_t *prefix, size_t prefix_len,
                     const uint8_t *h, size_t h_len)
{
    size_t t_len = prefix_len + h_len;

    if (em_len < (t_len + 11u)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    size_t ps_len = em_len - t_len - 3u;

    em[0] = 0x00u;
    em[1] = 0x01u;
    memset(em + 2u, 0xFF, ps_len);
    em[2u + ps_len] = 0x00u;
    if (prefix_len > 0u) {
        memcpy(em + 3u + ps_len, prefix, prefix_len);
    }
    memcpy(em + 3u + ps_len + prefix_len, h, h_len);

    return PSA_SUCCESS;
}

/* EMSA-PSS-ENCODE (RFC 8017 section 9.1.1), salt length = hash length or the
 * largest the key allows if that is smaller. */
static psa_status_t
emsa_pss_encode(psa_algorithm_t hash_alg, size_t hash_len,
                const uint8_t *m_hash,
                uint8_t *em, size_t em_len, size_t em_bits)
{
    uint8_t db[AMBIQ_CC3XX_RSA_MAX_KEY_BYTES];
    uint8_t mask[AMBIQ_CC3XX_RSA_MAX_KEY_BYTES];
    uint8_t mprime[8 + 32 + 32];
    uint8_t salt[32];
    uint8_t h[32];
    size_t h_out_len;
    psa_status_t status;

    if (em_len < (hash_len + 2u)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    size_t salt_len = em_len - hash_len - 2u;
    if (salt_len > hash_len) {
        salt_len = hash_len;
    }

    if (salt_len > 0u) {
        cc3xx_err_t err = cc3xx_lowlevel_rng_get_random(salt, salt_len,
                                                        CC3XX_RNG_DRBG);
        if (err != CC3XX_ERR_SUCCESS) {
            return PSA_ERROR_INSUFFICIENT_ENTROPY;
        }
    }

    /* H = Hash(0x00 * 8 || mHash || salt) */
    memset(mprime, 0, 8);
    memcpy(mprime + 8, m_hash, hash_len);
    memcpy(mprime + 8 + hash_len, salt, salt_len);

    status = cc3xx_hash_compute(hash_alg, mprime, 8u + hash_len + salt_len,
                                h, sizeof(h), &h_out_len);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /* DB = PS (zeros) || 0x01 || salt */
    size_t db_len = em_len - hash_len - 1u;
    size_t ps_len = db_len - salt_len - 1u;

    memset(db, 0, ps_len);
    db[ps_len] = 0x01u;
    memcpy(db + ps_len + 1u, salt, salt_len);

    status = mgf1(hash_alg, hash_len, h, hash_len, mask, db_len);
    if (status != PSA_SUCCESS) {
        return status;
    }

    for (size_t i = 0; i < db_len; i++) {
        em[i] = db[i] ^ mask[i];
    }

    size_t unused_bits = (8u * em_len) - em_bits;
    if (unused_bits > 0u) {
        em[0] &= (uint8_t)(0xFFu >> unused_bits);
    }

    memcpy(em + db_len, h, hash_len);
    em[em_len - 1u] = 0xBCu;

    return PSA_SUCCESS;
}

psa_status_t
ambiq_cc3xx_rsa_sign_hash(const psa_key_attributes_t *attributes,
                          const uint8_t *key_buffer, size_t key_buffer_size,
                          psa_algorithm_t alg,
                          const uint8_t *hash, size_t hash_length,
                          uint8_t *signature, size_t signature_size,
                          size_t *signature_length)
{
    der_int_t n, e, d;
    uint8_t em[AMBIQ_CC3XX_RSA_MAX_KEY_BYTES];
    psa_status_t status;

    *signature_length = 0;

    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_RSA_KEY_PAIR) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (!PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) && !PSA_ALG_IS_RSA_PSS(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    status = rsa_parse_private_parts(key_buffer, key_buffer_size, &n, &e, &d);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (n.len > AMBIQ_CC3XX_RSA_MAX_KEY_BYTES) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    size_t mod_bits = be_bit_length(n.p, n.len);
    if (mod_bits < 512u) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (signature_size < n.len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    memset(em, 0, sizeof(em));

    if (PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg)) {
        psa_algorithm_t hash_alg = PSA_ALG_SIGN_GET_HASH(alg);

        if (hash_alg == 0u) {
            status = emsa_pkcs1v15_encode(em, n.len, NULL, 0u, hash, hash_length);
        } else {
            const uint8_t *prefix;
            size_t prefix_len, expected_hash_len;

            status = digestinfo_for_hash(hash_alg, &prefix, &prefix_len,
                                         &expected_hash_len);
            if (status != PSA_SUCCESS) {
                return status;
            }
            if (hash_length != expected_hash_len) {
                return PSA_ERROR_INVALID_ARGUMENT;
            }

            status = emsa_pkcs1v15_encode(em, n.len, prefix, prefix_len,
                                          hash, hash_length);
        }
    } else {
        /* PSS. MGF1 runs on the CC312 hash engine: SHA-1/224/256 only. */
        psa_algorithm_t hash_alg = PSA_ALG_SIGN_GET_HASH(alg);
        size_t hash_len;

        switch (hash_alg) {
        case PSA_ALG_SHA_1:   hash_len = 20; break;
        case PSA_ALG_SHA_224: hash_len = 28; break;
        case PSA_ALG_SHA_256: hash_len = 32; break;
        default:
            return PSA_ERROR_NOT_SUPPORTED;
        }

        if (hash_length != hash_len) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }

        /* emBits = modBits - 1; when emLen < k the leading EM octet is zero. */
        size_t em_bits = mod_bits - 1u;
        size_t em_len = (em_bits + 7u) / 8u;

        status = emsa_pss_encode(hash_alg, hash_len, hash,
                                 em + (n.len - em_len), em_len, em_bits);
    }

    if (status != PSA_SUCCESS) {
        return status;
    }

    /* RSASP1: s = m^d mod n, on the PKA. */
    cc3xx_err_t err = ambiq_cc3xx_rsa_private(n.p, n.len, e.p, e.len,
                                              d.p, d.len, em, n.len,
                                              signature, n.len);
    if (err == CC3XX_ERR_NOT_IMPLEMENTED) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (err != CC3XX_ERR_SUCCESS) {
        return (err == CC3XX_ERR_FAULT_DETECTED) ? PSA_ERROR_CORRUPTION_DETECTED
                                                 : PSA_ERROR_GENERIC_ERROR;
    }

    *signature_length = n.len;

    return PSA_SUCCESS;
}
