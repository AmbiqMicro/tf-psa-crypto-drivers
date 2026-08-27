/*
 * Copyright (c) 2026, Ambiq Micro, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * @file cc3xx_platform_helpers.c
 *
 * @brief Apollo implementation of the CC3xx DMA prologue/epilogue hooks.
 *
 * The Apollo CC312 sits behind the CM55 data cache, so every DMA transfer needs
 * the following to maintain cache coherency:
 *
 *   1. Before the transfer, clean and invalidate both the input and the output
 *      window.
 *   2. After the transfer, issue a small dummy DLLI read from the tail of the
 *      output window. This ensures the engine's writes are pushed onto memory.
 *   3. Then invalidate the output window, so the CPU reads the DMA'd data
 *      rather than a line it speculatively filled while the DMA was in flight.
 *
 * Step 1 is done by the common driver under CC3XX_CONFIG_DMA_CACHE_FLUSH_ENABLE,
 * which is enabled in the current configuration.
 * Steps 2 and 3 have no equivalent in the common driver, so they are done here,
 * in the epilogue, which executes after the common driver disables the DMA clock
 * and after the transfer's completion is observed by the driver.
 *
 */

#include "cc3xx_platform_helpers.h"

#ifndef CC3XX_CONFIG_FILE
#include "cc3xx_config.h"
#else
#include CC3XX_CONFIG_FILE
#endif

#ifdef CC3XX_CONFIG_DMA_HOOKS_ENABLE

#include "cc3xx_dev.h"
#include "cc3xx_engine_state.h"

#ifdef CC3XX_CONFIG_DMA_CACHE_FLUSH_ENABLE
#include "cmsis.h"
#endif /* CC3XX_CONFIG_DMA_CACHE_FLUSH_ENABLE */

#ifdef CC3XX_CONFIG_DMA_REMAP_ENABLE
#error "cc3xx_platform_helpers.c: DMA remapping is not supported by the Apollo DMA hooks"
#endif /* CC3XX_CONFIG_DMA_REMAP_ENABLE */

/* Cache line size, and the DMA alignment the HAL uses for the same purpose. */
#define AMBIQ_CC3XX_DMA_ALIGNMENT 32U

static volatile uint32_t dummy_scratch[AMBIQ_CC3XX_DMA_ALIGNMENT / sizeof(uint32_t)]
    __attribute__((aligned(AMBIQ_CC3XX_DMA_ALIGNMENT)));

static uintptr_t g_output_addr;
static size_t g_output_size;

//*****************************************************************************
//
// Perform a tiny DMA read from the DLLI source tail into dummy SRAM.
//
//*****************************************************************************
static void dma_dummy_read_flush(uintptr_t src_addr, size_t length)
{
    if (src_addr == 0U || length == 0U)
    {
        return;
    }

    //
    // Wipe the dummy scratch buffer
    //
    for (size_t i = 0; i < sizeof(dummy_scratch) / sizeof(uint32_t); i++)
    {
        dummy_scratch[i] = 0U;
    }

    const enum cc3xx_engine_t saved_engine = cc3xx_engine_in_use;
    const size_t flush_len = (length < sizeof(dummy_scratch)) ?
                                        length : sizeof(dummy_scratch);
    const uintptr_t src_tail_addr = src_addr + (length - flush_len);

    //
    // Common driver has turned DMA off, reenable the DMA clock.
    //
    P_CC3XX->misc.dma_clk_enable = 0x1U;

    //
    // We must make sure to not run any data through any crypto engine.
    //
    cc3xx_lowlevel_set_engine(CC3XX_ENGINE_NONE);

    //
    // Mask all interrupts except SYM_DMA_COMPLETED
    //
    P_CC3XX->host_rgf.host_rgf_imr = 0x7F0U;

    //
    // Reset the AXI_ERROR and SYM_DMA_COMPLETED interrupts
    //
    P_CC3XX->host_rgf.host_rgf_icr |= 0xFF0U;

    //
    // Set DMA Destination
    //
    P_CC3XX->dout.dst_lli_word0 = (uint32_t) (uintptr_t) dummy_scratch;
    P_CC3XX->dout.dst_lli_word1 = (uint32_t) flush_len;

    //
    // Set DMA Source
    //
    P_CC3XX->din.src_lli_word0 = (uint32_t) src_tail_addr;
    /* Writing the length triggers the DMA */
    P_CC3XX->din.src_lli_word1 = (uint32_t) flush_len;

    //
    // Wait for CC312 DMA Completion
    //
    uint32_t irr_val = 0;
    do
    {
        irr_val = P_CC3XX->host_rgf.host_rgf_irr;
    }
    while (!(irr_val & SYM_DMA_COMPLETED));

    //
    // Clear interrupt.
    //
    P_CC3XX->host_rgf.host_rgf_icr = 0xFF0U;

    //
    // Wipe the dummy scratch buffer
    //
    for (size_t i = 0; i < sizeof(dummy_scratch) / sizeof(uint32_t); i++)
    {
        dummy_scratch[i] = 0U;
    }

    //
    // Restore the engine mode, then hand back to
    // common driver with DMA off.
    //
    cc3xx_lowlevel_set_engine(saved_engine);

    P_CC3XX->misc.dma_clk_enable = 0x0U;
}

void cc3xx_dma_platform_prologue(uintptr_t src, uintptr_t dst, size_t length)
{
    (void) src;
    g_output_addr = dst;
    g_output_size = (dst != (uintptr_t) 0U) ? length : (size_t) 0U;
}

void cc3xx_dma_platform_epilogue(void)
{
    if (g_output_size != (size_t) 0U)
    {
        dma_dummy_read_flush(g_output_addr, g_output_size);

#ifdef CC3XX_CONFIG_DMA_CACHE_FLUSH_ENABLE
        SCB_InvalidateDCache_by_Addr((volatile void *)g_output_addr,
                                     (int32_t)g_output_size);
#endif /* CC3XX_CONFIG_DMA_CACHE_FLUSH_ENABLE */
    }

    g_output_addr = (uintptr_t) 0U;
    g_output_size = (size_t) 0U;
}

#endif /* CC3XX_CONFIG_DMA_HOOKS_ENABLE */
