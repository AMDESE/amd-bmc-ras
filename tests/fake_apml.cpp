#include "fake_apml.hpp"

FakeApml& fake()
{
    static FakeApml instance;
    return instance;
}

void FakeApml::reset()
{
    readByteCalls = 0;
    writeByteCalls = 0;
    validityCalls = 0;
    dumpCalls = 0;
    sleepCalls = 0;
    readByte = nullptr;
    validity = nullptr;
}

extern "C"
{
oob_status_t __wrap_esmi_oob_read_byte(uint8_t soc, uint16_t reg, char*,
                                       uint8_t* buffer)
{
    fake().readByteCalls++;
    if (fake().readByte)
    {
        return fake().readByte(soc, reg, buffer);
    }
    *buffer = 0;
    return OOB_SUCCESS;
}

oob_status_t __wrap_esmi_oob_write_byte(uint8_t, uint16_t, char*, uint8_t)
{
    fake().writeByteCalls++;
    return OOB_SUCCESS;
}

oob_status_t __wrap_esmi_oob_cpuid(uint8_t, uint32_t, uint32_t* eax,
                                   uint32_t* ebx, uint32_t* ecx, uint32_t* edx)
{
    *eax = 0;
    *ebx = 0;
    *ecx = 0;
    *edx = 0;
    return OOB_SUCCESS;
}

oob_status_t __wrap_read_ras_df_err_validity_check(uint8_t soc, uint8_t blockId,
                                                   struct ras_df_err_chk* check)
{
    fake().validityCalls++;
    if (fake().validity)
    {
        return fake().validity(soc, blockId, check);
    }
    check->df_block_instances = 0;
    return OOB_SUCCESS;
}

oob_status_t __wrap_read_ras_df_err_dump(uint8_t, union ras_df_err_dump,
                                         uint32_t* data)
{
    fake().dumpCalls++;
    *data = 0;
    return OOB_SUCCESS;
}

// Counts the sleeps and does not wait, so a retry loop takes no real time.
unsigned int __wrap_sleep(unsigned int)
{
    fake().sleepCalls++;
    return 0;
}
}
