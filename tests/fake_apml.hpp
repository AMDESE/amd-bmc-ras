// Test double for the APML library calls used by the RAS service.
// The harness links with --wrap on these symbols (see meson.build, option
// 'tests'), so production code is unchanged.
#pragma once

#include <apml.h>
#include <esmi_cpuid_msr.h>
#include <esmi_mailbox.h>

#include <cstddef>
#include <cstdint>
#include <functional>

struct FakeApml
{
    size_t readByteCalls = 0;
    size_t writeByteCalls = 0;
    size_t validityCalls = 0;
    size_t dumpCalls = 0;
    size_t sleepCalls = 0;

    std::function<oob_status_t(uint8_t, uint16_t, uint8_t*)> readByte;
    std::function<oob_status_t(uint8_t, uint8_t, struct ras_df_err_chk*)>
        validity;

    // Back to "every call succeeds" with zero counters.
    void reset();
};

FakeApml& fake();
