#pragma once

extern "C"
{
#include "libcper/Cper.h"
}

constexpr uint8_t mcaDataBankLen = 128;
constexpr uint16_t debugDumpDataLen = 12124;
constexpr size_t mcaPspSynd1LoCode = 80;
constexpr size_t mcaPspSynd1HiCode = 84;
constexpr size_t mcaPspSynd2LoCode = 88;
constexpr size_t mcaPspSynd2HiCode = 92;
constexpr size_t length4 = 4;
constexpr size_t length8 = 8;
constexpr size_t length32 = 32;
constexpr size_t length96 = 96;
// Number of 32-bit words in the AMD PCIe error data buffer
// (AmdPcieErrorData::PcieData below). The PMFW reports a fixed-size PCIe
// error record of 91 DWORDs (364 bytes), so this bounds the PcieData array.
constexpr size_t length91 = 91;

struct CrashdumpData
{
    uint32_t McaData[mcaDataBankLen];
} __attribute__((packed));

using CRASHDUMP_T = CrashdumpData;

struct LastTransAddress
{
    uint32_t WdtData[length4];
} __attribute__((packed));

using LAST_TRANS_ADDR = LastTransAddress;

struct DfDump
{
    LAST_TRANS_ADDR LastTransAddr[length8];
} __attribute__((packed));

using DF_DUMP = DfDump;

struct AmdFatalErrorData
{
    EFI_IA32_X64_PROCESSOR_ERROR_RECORD ProcError;
    uint32_t SignatureID[length8];
    uint32_t Reserved[length8];
    uint16_t RegisterContextType;
    uint16_t RegisterArraySize;
    uint32_t MicrocodeVersion;
    uint64_t Ppin;
    CRASHDUMP_T CrashDumpData[length32];
    DF_DUMP DfDumpData;
    uint32_t Reserved1[length96];
    uint32_t DebugLogIdData[debugDumpDataLen];
} __attribute__((packed));

using EFI_AMD_FATAL_ERROR_DATA = AmdFatalErrorData;

struct RuntimeErrorInfo
{
    EFI_IA32_X64_PROCESSOR_ERROR_RECORD ProcError;
    EFI_IA32_X64_PROCESS_ERROR_INFO ErrorInfo;
    EFI_IA32_X64_PROCESSOR_CONTEXT_INFO ContextInfo;
    uint32_t DumpData[length32];
} __attribute__((packed));

using RUNTIME_ERROR_INFO = RuntimeErrorInfo;

struct FatalCperRecord
{
    EFI_COMMON_ERROR_RECORD_HEADER Header;
    EFI_ERROR_SECTION_DESCRIPTOR* SectionDescriptor;
    EFI_AMD_FATAL_ERROR_DATA* ErrorRecord;
} __attribute__((packed));

struct McaRuntimeCperRecord
{
    EFI_COMMON_ERROR_RECORD_HEADER Header;
    EFI_ERROR_SECTION_DESCRIPTOR* SectionDescriptor;
    RUNTIME_ERROR_INFO* McaErrorInfo;
} __attribute__((packed));

struct AmdPcieErrorData
{
    uint32_t PcieData[length91];
} __attribute__((packed));

using EFI_AMD_PCIE_ERROR_DATA = AmdPcieErrorData;

struct PcieRuntimeCperRecord
{
    EFI_COMMON_ERROR_RECORD_HEADER Header;
    EFI_ERROR_SECTION_DESCRIPTOR* SectionDescriptor;
    EFI_AMD_PCIE_ERROR_DATA* PcieErrorData;
} __attribute__((packed));

constexpr size_t coreDebugDumpHeaderSize = 64;
constexpr size_t coreDebugDumpReservedSize = 22;
constexpr size_t instancesPerCore = 128;

struct CoreDebugDumpValidBits
{
    uint16_t apicIdValid:1;
    uint16_t cpuidValid:1;
    uint16_t reserved:14;
} __attribute__((packed));

struct CoreDebugDumpHeader
{
    CoreDebugDumpValidBits validBits;
    uint64_t apicId;
    struct
    {
        uint64_t eax;
        uint64_t ebx;
        uint64_t ecx;
        uint64_t edx;
    } cpuidInfo;
    uint8_t reserved[coreDebugDumpReservedSize];
} __attribute__((packed));

struct CoreDebugDumpSection
{
    CoreDebugDumpHeader header;
    uint32_t* payload;
} __attribute__((packed));

struct CoreDebugDumpCperRecord
{
    EFI_COMMON_ERROR_RECORD_HEADER Header;
    EFI_ERROR_SECTION_DESCRIPTOR* SectionDescriptor;
    CoreDebugDumpSection* DebugDumpSection;
} __attribute__((packed));

constexpr size_t pmicFaultRegCount = 8;
constexpr size_t pmicPersistentLogLen = 30;

// AMD DDR5 PMIC error section (non-standard, 54 bytes).
struct PmicErrorSection
{
    uint32_t SectionVersion;
    uint32_t SectionLength;
    uint32_t ValidBits;
    uint8_t SocketId;
    uint8_t ChannelId;
    uint8_t DimmSlot;
    uint8_t PmicIndex;
    uint8_t FaultStatus[pmicFaultRegCount];
    uint8_t PersistentLogs[pmicPersistentLogLen];
} __attribute__((packed));
static_assert(sizeof(PmicErrorSection) == 54);

struct PmicCperRecord
{
    EFI_COMMON_ERROR_RECORD_HEADER Header;
    EFI_ERROR_SECTION_DESCRIPTOR SectionDescriptor;
    PmicErrorSection ErrorSection;
} __attribute__((packed));
