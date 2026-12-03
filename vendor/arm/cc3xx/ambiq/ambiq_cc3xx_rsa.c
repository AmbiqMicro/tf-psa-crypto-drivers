/*
 * Copyright (c) 2026, Ambiq Micro, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ambiq_cc3xx_rsa.h"

#include <string.h>

#include "cc3xx_pka.h"
#include "cc3xx_error.h"
#include "cc3xx_stdlib.h"
#include "fatal_error.h"

/*
 * Operands are marshalled into a word-aligned, zero-left-padded big-endian
 * buffer whose length is a multiple of 4. cc3xx_lowlevel_pka_*_reg_swap_endian()
 * interprets its buffer as a big-endian octet string of the given byte length;
 * using a word-multiple length keeps it on the aligned code path (the
 * sub-word remainder path would require a specific buffer alignment). Leading
 * zeros do not change the value, and pka_set_modulus() derives the operation
 * size from the modulus bit count, so padding is transparent.
 */
#define RSA_WORDS (AMBIQ_CC3XX_RSA_MAX_KEY_BYTES / sizeof(uint32_t))

/* Right-align a big-endian octet string into a buf_len-byte buffer. */
static void
be_load(uint32_t *dst_words, size_t buf_len, const uint8_t *src, size_t src_len)
{
    uint8_t *dst = (uint8_t *)dst_words;

    memset(dst, 0, buf_len - src_len);
    memcpy(dst + (buf_len - src_len), src, src_len);
}

cc3xx_err_t
ambiq_cc3xx_rsa_public(const uint8_t *n, size_t n_len,
                       const uint8_t *e, size_t e_len,
                       const uint8_t *in, size_t in_len,
                       uint8_t *out, size_t out_len)
{
    /* Single scratch buffer, reused sequentially: the PKA SRAM writes are
     * synchronous, so the host copy is dead once written. */
    uint32_t scratch[RSA_WORDS];
    size_t buf_len;
    cc3xx_pka_reg_id_t r_n, r_in, r_e, r_out;
    cc3xx_err_t err = CC3XX_ERR_SUCCESS;

    if ((n == NULL) || (e == NULL) || (in == NULL) || (out == NULL)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        return CC3XX_ERR_INVALID_DATA;
    }

    /* The PKA operation-size cap (cc3xx_pka.c asserts <= 256 bytes) bounds the
     * modulus. Larger keys must fall back to the software implementation. */
    if ((n_len == 0) || (n_len > AMBIQ_CC3XX_RSA_MAX_KEY_BYTES)) {
        return CC3XX_ERR_NOT_IMPLEMENTED;
    }

    /* RSAVP1/RSAEP: the input must be a valid representative mod n, and the
     * caller must give room for exactly one modulus-sized result. */
    if ((out_len != n_len) ||
        (e_len == 0) || (e_len > n_len) ||
        (in_len == 0) || (in_len > n_len)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        return CC3XX_ERR_INVALID_DATA;
    }

    /* An even modulus would break the Barrett reduction the PKA uses; every
     * RSA modulus is a product of odd primes. */
    if ((n[n_len - 1] & 1u) == 0u) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        return CC3XX_ERR_INVALID_DATA;
    }

    /* The driver keeps a single global PKA context and does not lock. */
    if (cc3xx_lowlevel_pka_is_initialized()) {
        FATAL_ERR(CC3XX_ERR_ENGINE_IN_USE);
        return CC3XX_ERR_ENGINE_IN_USE;
    }

    buf_len = (n_len + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1);

    cc3xx_lowlevel_pka_init(buf_len);

    r_n = cc3xx_lowlevel_pka_allocate_reg();
    be_load(scratch, buf_len, n, n_len);
    cc3xx_lowlevel_pka_write_reg_swap_endian(r_n, scratch, buf_len);

    /* Computes the Barrett tag and the N_MASK used by mod_exp; requires
     * CC3XX_CONFIG_PKA_CALC_NP_ENABLE (asserted by the config header). */
    cc3xx_lowlevel_pka_set_modulus(r_n, true, 0);

    r_in = cc3xx_lowlevel_pka_allocate_reg();
    be_load(scratch, buf_len, in, in_len);
    cc3xx_lowlevel_pka_write_reg_swap_endian(r_in, scratch, buf_len);

    /* RFC 8017: reject a representative outside [1, n-1]. mod_exp also asserts
     * base < N, so this check must precede it. */
    if (!cc3xx_lowlevel_pka_less_than(r_in, CC3XX_PKA_REG_N)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        err = CC3XX_ERR_INVALID_DATA;
        goto out;
    }
    if (cc3xx_lowlevel_pka_are_equal_si(r_in, 0)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        err = CC3XX_ERR_INVALID_DATA;
        goto out;
    }

    r_e = cc3xx_lowlevel_pka_allocate_reg();
    be_load(scratch, buf_len, e, e_len);
    cc3xx_lowlevel_pka_write_reg_swap_endian(r_e, scratch, buf_len);

    /* mod_exp asserts exponent < N. A sane public exponent always is, but a
     * malformed key must not trip an assertion. */
    if (!cc3xx_lowlevel_pka_less_than(r_e, CC3XX_PKA_REG_N)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        err = CC3XX_ERR_INVALID_DATA;
        goto out;
    }

    r_out = cc3xx_lowlevel_pka_allocate_reg();

    cc3xx_lowlevel_pka_mod_exp(r_in, r_e, r_out);

    cc3xx_lowlevel_pka_read_reg_swap_endian(r_out, scratch, buf_len);
    memcpy(out, (const uint8_t *)scratch + (buf_len - n_len), n_len);

out:
    /* pka_uninit() drops the whole register file and gates the engine clock,
     * so the error paths need no explicit LIFO unwind. */
    cc3xx_lowlevel_pka_uninit();

    return err;
}

cc3xx_err_t
ambiq_cc3xx_rsa_private(const uint8_t *n, size_t n_len,
                        const uint8_t *e, size_t e_len,
                        const uint8_t *d, size_t d_len,
                        const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_len)
{
    uint32_t scratch[RSA_WORDS];
    size_t buf_len;
    cc3xx_pka_reg_id_t r_n, r_m, r_e, r_d, r_r, r_t, r_mb, r_sb, r_rinv;
    cc3xx_err_t err = CC3XX_ERR_SUCCESS;

    if ((n == NULL) || (e == NULL) || (d == NULL) || (in == NULL) ||
        (out == NULL)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        return CC3XX_ERR_INVALID_DATA;
    }

    if ((n_len == 0) || (n_len > AMBIQ_CC3XX_RSA_MAX_KEY_BYTES)) {
        return CC3XX_ERR_NOT_IMPLEMENTED;
    }

    if ((out_len != n_len) ||
        (e_len == 0) || (e_len > n_len) ||
        (d_len == 0) || (d_len > n_len) ||
        (in_len == 0) || (in_len > n_len)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        return CC3XX_ERR_INVALID_DATA;
    }

    if ((n[n_len - 1] & 1u) == 0u) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        return CC3XX_ERR_INVALID_DATA;
    }

    if (cc3xx_lowlevel_pka_is_initialized()) {
        FATAL_ERR(CC3XX_ERR_ENGINE_IN_USE);
        return CC3XX_ERR_ENGINE_IN_USE;
    }

    buf_len = (n_len + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1);

    cc3xx_lowlevel_pka_init(buf_len);

    r_n = cc3xx_lowlevel_pka_allocate_reg();
    be_load(scratch, buf_len, n, n_len);
    cc3xx_lowlevel_pka_write_reg_swap_endian(r_n, scratch, buf_len);
    cc3xx_lowlevel_pka_set_modulus(r_n, true, 0);

    /* Every register is allocated up front so that the exit path can clear
     * all of them; pka_uninit() does not wipe the PKA SRAM. */
    r_m = cc3xx_lowlevel_pka_allocate_reg();
    r_e = cc3xx_lowlevel_pka_allocate_reg();
    r_d = cc3xx_lowlevel_pka_allocate_reg();
    r_r = cc3xx_lowlevel_pka_allocate_reg();
    r_t = cc3xx_lowlevel_pka_allocate_reg();
    r_mb = cc3xx_lowlevel_pka_allocate_reg();
    r_sb = cc3xx_lowlevel_pka_allocate_reg();
    r_rinv = cc3xx_lowlevel_pka_allocate_reg();

    be_load(scratch, buf_len, in, in_len);
    cc3xx_lowlevel_pka_write_reg_swap_endian(r_m, scratch, buf_len);
    if (!cc3xx_lowlevel_pka_less_than(r_m, CC3XX_PKA_REG_N) ||
        cc3xx_lowlevel_pka_are_equal_si(r_m, 0)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        err = CC3XX_ERR_INVALID_DATA;
        goto out;
    }

    be_load(scratch, buf_len, e, e_len);
    cc3xx_lowlevel_pka_write_reg_swap_endian(r_e, scratch, buf_len);
    if (!cc3xx_lowlevel_pka_less_than(r_e, CC3XX_PKA_REG_N)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        err = CC3XX_ERR_INVALID_DATA;
        goto out;
    }

    be_load(scratch, buf_len, d, d_len);
    cc3xx_lowlevel_pka_write_reg_swap_endian(r_d, scratch, buf_len);
    cc3xx_secure_erase_buffer(scratch, RSA_WORDS);
    if (!cc3xx_lowlevel_pka_less_than(r_d, CC3XX_PKA_REG_N)) {
        FATAL_ERR(CC3XX_ERR_INVALID_DATA);
        err = CC3XX_ERR_INVALID_DATA;
        goto out;
    }

    /* Blinding factor r in [1, n-1]. */
    do {
        err = cc3xx_lowlevel_pka_set_to_random_within_modulus(r_r);
        if (err != CC3XX_ERR_SUCCESS) {
            goto out;
        }
    } while (cc3xx_lowlevel_pka_are_equal_si(r_r, 0));

    /* mb = m * r^e mod n, sb = mb^d mod n, s = sb * r^-1 mod n. */
    cc3xx_lowlevel_pka_mod_exp(r_r, r_e, r_t);
    cc3xx_lowlevel_pka_mod_mul(r_m, r_t, r_mb);
    cc3xx_lowlevel_pka_mod_exp(r_mb, r_d, r_sb);
    cc3xx_lowlevel_pka_mod_inv(r_r, r_rinv);
    cc3xx_lowlevel_pka_mod_mul(r_sb, r_rinv, r_t);

    /* Release the result only if s^e mod n gives back m. */
    cc3xx_lowlevel_pka_mod_exp(r_t, r_e, r_mb);
    if (!cc3xx_lowlevel_pka_are_equal(r_mb, r_m)) {
        FATAL_ERR(CC3XX_ERR_FAULT_DETECTED);
        err = CC3XX_ERR_FAULT_DETECTED;
        goto out;
    }

    cc3xx_lowlevel_pka_read_reg_swap_endian(r_t, scratch, buf_len);
    memcpy(out, (const uint8_t *)scratch + (buf_len - n_len), n_len);

out:
    cc3xx_lowlevel_pka_clear(r_d);
    cc3xx_lowlevel_pka_clear(r_r);
    cc3xx_lowlevel_pka_clear(r_rinv);
    cc3xx_lowlevel_pka_clear(r_mb);
    cc3xx_lowlevel_pka_clear(r_sb);
    cc3xx_lowlevel_pka_clear(r_t);
    cc3xx_lowlevel_pka_uninit();
    cc3xx_secure_erase_buffer(scratch, RSA_WORDS);

    return err;
}
