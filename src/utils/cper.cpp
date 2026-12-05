#include "utils/cper.hpp"

#include "base_manager.hpp"
#include "oem_cper.hpp"
#include "utils/util.hpp"

#include <phosphor-logging/lg2.hpp>
#include <phosphor-logging/log.hpp>

#include <initializer_list>
#include <regex>

namespace amd
{
namespace ras
{
namespace util
{
namespace cper
{

// Internal constants
constexpr size_t maxByte = 0xFF;
constexpr size_t singleBit = 1;
constexpr size_t doubleBit = 2;
constexpr size_t tripleBit = 3;
constexpr size_t quadBit = 4;
constexpr size_t hexBit = 6;
constexpr size_t octet = 8;
constexpr size_t nineteen = 19;
constexpr uint16_t hundred = 100;
constexpr uint16_t value256 = 0x100;
constexpr size_t maxCperCount = 10;

// IA32/X64 Processor Error Section ValidFields (UEFI N.2.4.2)
constexpr uint64_t procErrApicIdValid = 0x1;
constexpr uint64_t procErrCpuIdValid = 0x2;
constexpr uint64_t procErrInfoNum = 1;
constexpr uint64_t procCtxInfoNum = 1;
constexpr size_t procErrInfoNumShift = 2;
constexpr size_t procCtxInfoNumShift = 8;

EFI_GUID gEfiEventCreatorIdGuid = {
    0x61FA3FAC,
    0xCB80,
    0x4292,
    {0x8B, 0xFB, 0xD6, 0x43, 0xB1, 0xDE, 0x17, 0xF4}};

EFI_GUID gEfiAmdCrashdumpGuid = {
    0x32AC0C78,
    0x2623,
    0x48F6,
    {0xB0, 0xD0, 0x73, 0x65, 0x72, 0x5F, 0xD6, 0xAE}};

EFI_GUID gEfiIa32x64ErrorTypeMsCheckGuid = {
    0x48AB7F57,
    0xDC34,
    0x4f6c,
    {0xA7, 0xD3, 0xB0, 0xB5, 0xB0, 0xA7, 0x43, 0x14}};

EFI_GUID gEfiPcieErrorSectionGuid = {
    0xd995e954,
    0xbbc1,
    0x430f,
    {0xad, 0x91, 0xb4, 0x4d, 0xcb, 0x3c, 0x6f, 0x35}};

EFI_GUID gEfiProcessorSpecificErrorSectionGuid = {
    0xdc3ea0b0,
    0xa144,
    0x4797,
    {0xb9, 0x5b, 0x53, 0xfa, 0x24, 0x2b, 0x6e, 0x1d}};

EFI_GUID gEfiEventNotificationTypePcieGuid = {
    0xCF93C01F,
    0x1A16,
    0x4dfc,
    {0xB8, 0xBC, 0x9C, 0x4D, 0xAF, 0x67, 0xC1, 0x04}};

EFI_GUID gEfiEventNotificationTypeCmcGuid = {
    0x2DCE8BB1,
    0xBDD7,
    0x450e,
    {0xB9, 0xAD, 0x9C, 0xF4, 0xEB, 0xD4, 0xF8, 0x90}};

EFI_GUID gEfiEventNotificationTypeMceGuid = {
    0xE8F56FFE,
    0x919C,
    0x4cc5,
    {0xBA, 0x88, 0x65, 0xAB, 0xE1, 0x49, 0x13, 0xBB}};

template void dumpHeader(const std::shared_ptr<FatalCperRecord>& data,
                         uint16_t sectionCount, uint32_t errorSeverity,
                         const std::string_view& errorType, uint32_t,
                         uint64_t& recordId);

template void dumpHeader(const std::shared_ptr<McaRuntimeCperRecord>& data,
                         uint16_t sectionCount, uint32_t errorSeverity,
                         const std::string_view& errorType, uint32_t boardId,
                         uint64_t& recordId);

template void dumpHeader(const std::shared_ptr<PcieRuntimeCperRecord>& data,
                         uint16_t sectionCount, uint32_t errorSeverity,
                         const std::string_view& errorType, uint32_t boardId,
                         uint64_t& recordId);

template void dumpErrorDescriptor(const std::shared_ptr<FatalCperRecord>&,
                                  uint16_t, const std::string_view&, uint32_t*,
                                  uint8_t);

template void dumpErrorDescriptor(const std::shared_ptr<McaRuntimeCperRecord>&,
                                  uint16_t, const std::string_view&, uint32_t*,
                                  uint8_t);

template void dumpErrorDescriptor(const std::shared_ptr<PcieRuntimeCperRecord>&,
                                  uint16_t, const std::string_view&, uint32_t*,
                                  uint8_t);

template std::string createFile(const std::shared_ptr<FatalCperRecord>&,
                                const std::string_view&, uint16_t, size_t&,
                                const std::string&);

template std::string createFile(const std::shared_ptr<McaRuntimeCperRecord>&,
                                const std::string_view&, uint16_t, size_t&,
                                const std::string&);

template std::string createFile(const std::shared_ptr<PcieRuntimeCperRecord>&,
                                const std::string_view&, uint16_t, size_t&,
                                const std::string&);

std::string findCperFilename(size_t number, const std::string& node)
{
    std::regex pattern;
    if (node == "1" || node == "2")
    {
        pattern = std::regex(
            ".*" + node + ".*error" + std::to_string(number) + "\\.cper");
    }
    else
    {
        pattern = std::regex(".*" + std::to_string(number) + "\\.cper");
    }

    for (const auto& entry : std::filesystem::directory_iterator(RAS_DIR))
    {
        std::string filename = entry.path().filename().string();
        if (std::regex_match(filename, pattern))
        {
            return filename;
        }
    }

    return "";
}

void createIndexFile(size_t& errCount, const std::string& node)
{
    std::string indexFile = std::string(INDEX_FILE) + "_" + node;
    std::string rasDir = RAS_DIR;

    amd::ras::util::createFile(rasDir, indexFile);

    std::ifstream file(indexFile);
    if (file.is_open())
    {
        if (!(file >> errCount))
        {
            throw std::runtime_error("Failed to read CPER index number");
        }
        file.close();
    }
    else
    {
        throw std::runtime_error("Failed to read from index file");
    }
}

/* CpuIdInfo is a 48-byte field that holds CPUID Fn0000_0001 EAX, EBX, ECX
 * and EDX as four little-endian 64-bit values followed by 16 reserved bytes
 * (UEFI N.2.4.2, EFI_IA32_X64_CPU_ID in libcper). */
static void fillCpuIdInfo(EFI_IA32_X64_PROCESSOR_ERROR_RECORD& procError,
                          const CpuId& id)
{
    const uint64_t regs[quadBit] = {id.eax, id.ebx, id.ecx, id.edx};

    std::memset(procError.CpuIdInfo, 0, sizeof(procError.CpuIdInfo));
    std::memcpy(procError.CpuIdInfo, regs, sizeof(regs));
    procError.ApicId = ((id.ebx >> 24) & maxByte);
}

void dumpProcessorError(const std::shared_ptr<FatalCperRecord>& fatalPtr,
                        uint8_t socNum, const std::unique_ptr<CpuId[]>& cpuId,
                        std::vector<size_t>& socIndex, uint16_t numbanks)
{
    for (size_t i : socIndex)
    {
        if (i == socNum)
        {
            /*bit 0: APIC_ID Valid
              bit 1: CPUID Valid
              bit 2: RSVD
              bits 3-7: RSVD
              bits 8-13: Number of Processor Context Info structures present
              bits 14-63: RSVD*/
            fatalPtr->ErrorRecord[i].ProcError.ValidFields = tripleBit;
            fillCpuIdInfo(fatalPtr->ErrorRecord[i].ProcError, cpuId[i]);

            if (numbanks != 0)
            {
                fatalPtr->ErrorRecord[i].ProcError.ValidFields |= value256;
            }
        }
    }
}

void dumpProcErrorInfoSection(
    const std::shared_ptr<McaRuntimeCperRecord>& procPtr, uint16_t instCount,
    uint64_t* checkInfo, uint32_t sectionStart, uint8_t cpuIndex,
    const std::unique_ptr<CpuId[]>& cpuId)
{
    for (uint32_t i = sectionStart; i < sectionStart + instCount; i++)
    {
        /* Every runtime section carries exactly one Processor Error Info
         * structure and one Processor Context Info structure (UEFI N.2.4.2.1):
         * bit 0     : Local APIC ID valid
         * bit 1     : CPUID info valid
         * bits 7:2  : number of Processor Error Info structures
         * bits 13:8 : number of Processor Context Info structures */
        procPtr->McaErrorInfo[i].ProcError.ValidFields =
            procErrApicIdValid | procErrCpuIdValid |
            (procErrInfoNum << procErrInfoNumShift) |
            (procCtxInfoNum << procCtxInfoNumShift);

        fillCpuIdInfo(procPtr->McaErrorInfo[i].ProcError, cpuId[cpuIndex]);

        memcpy(&procPtr->McaErrorInfo[i].ErrorInfo.ErrorType,
               &gEfiIa32x64ErrorTypeMsCheckGuid, sizeof(EFI_GUID));
        procPtr->McaErrorInfo[i].ErrorInfo.ValidFields = singleBit;
        procPtr->McaErrorInfo[i].ErrorInfo.CheckInfo.Data64 = checkInfo[i];
        procPtr->McaErrorInfo[i].ContextInfo.RegisterType = singleBit; // MSR
        /* Size in bytes of the register array that follows the context
         * header: the whole MCA bank dump */
        procPtr->McaErrorInfo[i].ContextInfo.ArraySize =
            sizeof(procPtr->McaErrorInfo[i].DumpData);
    }
}

void dumpContext(const std::shared_ptr<FatalCperRecord>& fatalPtr,
                 uint16_t numbanks, uint16_t bytespermca, uint8_t socNum,
                 const std::unique_ptr<uint64_t[]>& ppin,
                 const std::unique_ptr<uint32_t[]>& uCode, size_t contextType)
{
    fatalPtr->ErrorRecord[socNum].Ppin = ppin[socNum];
    fatalPtr->ErrorRecord[socNum].MicrocodeVersion = uCode[socNum];

    if (numbanks != 0)
    {
        fatalPtr->ErrorRecord[socNum].RegisterContextType =
            contextType; // MSR Registers
        fatalPtr->ErrorRecord[socNum].RegisterArraySize =
            numbanks * bytespermca;
    }
}

std::string getCperFilename(size_t num)
{
    return "ras-error" + std::to_string(num) + ".cper";
}

bool checkSignatureIdMatch(std::map<std::string, std::string>* configSigIdList,
                           const std::shared_ptr<FatalCperRecord>& rcd)
{
    bool ret = false;
    size_t socNum = 0;
    uint32_t tempVar[2][8];

    for (socNum = 0; socNum < socket2; socNum++)
    {
        std::memcpy(tempVar[socNum], rcd->ErrorRecord[socNum].SignatureID,
                    sizeof(tempVar[socNum]));
    }

    for (socNum = 0; socNum < socket2; socNum++)
    {
        bool equal = false;
        for (const auto& pair : *configSigIdList)
        {
            bool equal =
                amd::ras::util::compareBitwiseAnd(tempVar[socNum], pair.second);

            if (equal == true)
            {
                lg2::info(
                    "Signature ID matched with the config ile signature ID list\n");
                ret = true;
                break;
            }
        }
        if (equal == true)
        {
            break;
        }
    }
    return ret;
}

/* Rank of a CPER severity, higher is more severe:
   Fatal > non-fatal uncorrected (recoverable) > corrected > informational */
static int severityRank(uint32_t severity)
{
    switch (severity)
    {
        case sevFatal:
            return 3;
        case sevNonFatalUncorrected:
            return 2;
        case sevNonFatalCorrected:
            return 1;
        default:
            return 0;
    }
}

/*The function returns the highest severity out of all Section Severity for CPER
  header Severity Order = Fatal > non-fatal uncorrected > corrected >
  informational*/
bool calculateSeverity(uint32_t* severity, uint16_t sectionCount,
                       uint32_t* highestSeverity,
                       const std::string_view& errorType)
{
    bool rc = true;

    *highestSeverity = sevInformational;

    for (size_t i = 0; i < sectionCount; i++)
    {
        if ((severity[i] == sevFatal) && (errorType != runtimePcieErr))
        {
            lg2::error("Error Severity is fatal. This must be captured "
                       "in Crashdump CPER, not runtime CPER");
            rc = false;
            continue;
        }

        if (severityRank(severity[i]) > severityRank(*highestSeverity))
        {
            *highestSeverity = severity[i];
        }
    }
    return rc;
}

bool isUncorrected(uint32_t severity)
{
    return (severity == sevFatal) || (severity == sevNonFatalUncorrected);
}

uint32_t pcieErrorSeverity(const uint32_t* aer, uint32_t oobAerHeader)
{
    // The harvest stores 0xBAADDA7A for a dword it could not read. Do not
    // derive the severity from such a value (its bit 6 alone would read as a
    // fatal error message received): use the firmware severity instead.
    constexpr uint32_t aerReadFailed = 0xBAADDA7A;
    for (size_t idx : {aerUncorrStatus, aerUncorrMask, aerUncorrSeverity,
                       aerCorrStatus, aerCorrMask, aerRootErrStatus})
    {
        if (aer[idx] == aerReadFailed)
        {
            uint32_t fwSeverity = oobAerHeader & maxByte;
            return (fwSeverity <= sevInformational) ? fwSeverity
                                                    : sevInformational;
        }
    }

    const uint32_t uncorrected =
        aer[aerUncorrStatus] & ~aer[aerUncorrMask];
    const uint32_t corrected = aer[aerCorrStatus] & ~aer[aerCorrMask];
    const uint32_t rootStatus = aer[aerRootErrStatus];

    if (uncorrected != 0)
    {
        return (uncorrected & aer[aerUncorrSeverity]) ? sevFatal
                                                      : sevNonFatalUncorrected;
    }
    if (rootStatus & rootErrFatalMsgRcvd)
    {
        return sevFatal;
    }
    if (rootStatus & rootErrNonFatalMsgRcvd)
    {
        return sevNonFatalUncorrected;
    }
    if ((corrected != 0) || (rootStatus & rootErrCorRcvd))
    {
        return sevNonFatalCorrected;
    }

    // Nothing logged in AER: fall back to the firmware severity
    uint32_t fwSeverity = oobAerHeader & maxByte;
    return (fwSeverity <= sevInformational) ? fwSeverity : sevInformational;
}

template <typename PtrType>
void calculateTimestamp(const std::shared_ptr<PtrType>& data)
{
    using namespace std;
    using namespace std::chrono;
    using days = duration<int, ratio_multiply<hours::period, ratio<24>>::type>;

    system_clock::time_point now = system_clock::now();
    system_clock::duration tp = now.time_since_epoch();

    days d = duration_cast<days>(tp);
    tp -= d;
    hours h = duration_cast<hours>(tp);
    tp -= h;
    minutes m = duration_cast<minutes>(tp);
    tp -= m;
    seconds s = duration_cast<seconds>(tp);
    tp -= s;

    time_t tt = system_clock::to_time_t(now);
    tm utc_tm = *gmtime(&tt);

    // UEFI CPER record header timestamp: every field except Flag is BCD
    // (decoded with bcd2bin by the Linux kernel and with bcd_to_int by
    // libcper); Century and Year split the full year, e.g. 20 and 26.
    const auto toBcd = [](int value) {
        return static_cast<uint8_t>(((value / 10) << 4) | (value % 10));
    };
    const int fullYear = utc_tm.tm_year + 1900;

    data->Header.TimeStamp.Seconds = toBcd(utc_tm.tm_sec);
    data->Header.TimeStamp.Minutes = toBcd(utc_tm.tm_min);
    data->Header.TimeStamp.Hours = toBcd(utc_tm.tm_hour);
    data->Header.TimeStamp.Flag = singleBit;
    data->Header.TimeStamp.Day = toBcd(utc_tm.tm_mday);
    data->Header.TimeStamp.Month = toBcd(utc_tm.tm_mon + 1);
    data->Header.TimeStamp.Year = toBcd(fullYear % hundred);
    data->Header.TimeStamp.Century = toBcd(fullYear / hundred);
}

template <typename PtrType>
void dumpHeader(const std::shared_ptr<PtrType>& data, uint16_t sectionCount,
                uint32_t errorSeverity, const std::string_view& errorType,
                uint32_t boardId, uint64_t& recordId)
{
    data->Header.SignatureStart = 0x52455043; // CPER
    data->Header.Revision = value256;
    data->Header.SignatureEnd = 0xFFFFFFFF;

    /*Number of valid sections associated with the record*/
    data->Header.SectionCount = sectionCount;

    /*0 - Non-fatal uncorrected ; 1 - Fatal ; 2 - Corrected*/
    data->Header.ErrorSeverity = errorSeverity;

    /*Bit 0 = 1 -> PlatformID field contains valid info
      Bit 1 = 1 -> TimeStamp field contains valid info
      Bit 2 = 1 -> PartitionID field contains valid info*/
    data->Header.ValidationBits = (cperValidPlatformId | cperValidTimestamp);

    calculateTimestamp(data);

    data->Header.PlatformID.Data1 = boardId;

    memcpy(&data->Header.CreatorID, &gEfiEventCreatorIdGuid, sizeof(EFI_GUID));

    data->Header.RecordID = recordId++;

    /*Size of whole CPER record*/
    if ((errorType == runtimeMcaErr) || (errorType == runtimeDramErr))
    {
        data->Header.RecordLength =
            sizeof(EFI_COMMON_ERROR_RECORD_HEADER) +
            (sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount) +
            (sizeof(RUNTIME_ERROR_INFO) * sectionCount);

        if (errorSeverity == doubleBit)
        {
            memcpy(&data->Header.NotificationType,
                   &gEfiEventNotificationTypeCmcGuid, sizeof(EFI_GUID));
        }
        else
        {
            memcpy(&data->Header.NotificationType,
                   &gEfiEventNotificationTypeMceGuid, sizeof(EFI_GUID));
        }
    }
    else if (errorType == runtimePcieErr)
    {
        data->Header.RecordLength =
            sizeof(EFI_COMMON_ERROR_RECORD_HEADER) +
            (sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount) +
            (sizeof(EFI_AMD_PCIE_ERROR_DATA) * sectionCount);

        memcpy(&data->Header.NotificationType,
               &gEfiEventNotificationTypePcieGuid, sizeof(EFI_GUID));
    }
    else if (errorType == fatalErr)
    {
        data->Header.RecordLength =
            sizeof(EFI_COMMON_ERROR_RECORD_HEADER) +
            (sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount) +
            (sizeof(EFI_AMD_FATAL_ERROR_DATA) * sectionCount);

        memcpy(&data->Header.NotificationType,
               &gEfiEventNotificationTypeMceGuid, sizeof(EFI_GUID));
    }

    /*TimeStamp when OOB controller received the event*/
    calculateTimestamp(data);
}

template <typename PtrType>
void dumpErrorDescriptor(const std::shared_ptr<PtrType>& data,
                         uint16_t sectionCount,
                         const std::string_view& errorType, uint32_t* severity,
                         uint8_t progId)
{
    for (size_t i = 0; i < sectionCount; i++)
    {
        if (errorType == fatalErr)
        {
            /*offset in bytes of the corresponding section body
              from the base of the record header*/
            data->SectionDescriptor[i].SectionOffset =
                sizeof(EFI_COMMON_ERROR_RECORD_HEADER) +
                (sectionCount * sizeof(EFI_ERROR_SECTION_DESCRIPTOR)) +
                (i * sizeof(EFI_AMD_FATAL_ERROR_DATA));

            /*The length in bytes of the section body*/
            data->SectionDescriptor[i].SectionLength =
                sizeof(EFI_AMD_FATAL_ERROR_DATA);

            memcpy(&data->SectionDescriptor[i].SectionType,
                   &gEfiAmdCrashdumpGuid, sizeof(EFI_GUID));

            data->SectionDescriptor[i].Severity = singleBit; // 1 = Fatal

            data->SectionDescriptor[i].FruString[0] = 'P';
            data->SectionDescriptor[i].FruString[1] = '0' + i;
        }
        else if ((errorType == runtimeMcaErr) || (errorType == runtimeDramErr))
        {
            data->SectionDescriptor[i].SectionOffset =
                sizeof(EFI_COMMON_ERROR_RECORD_HEADER) +
                (sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount) +
                (sizeof(RUNTIME_ERROR_INFO) * i);

            data->SectionDescriptor[i].SectionLength =
                sizeof(RUNTIME_ERROR_INFO);
            data->SectionDescriptor[i].SectionType =
                gEfiProcessorSpecificErrorSectionGuid;

            data->SectionDescriptor[i].Severity = severity[i];

            if (strcasecmp(data->SectionDescriptor[i].FruString, "null") == 0)
            {
                std::strncpy(data->SectionDescriptor[i].FruString,
                             "MemoryError", nineteen);
                data->SectionDescriptor[i].FruString[nineteen] = '\0';
            }
            else if (data->SectionDescriptor[i].FruString[0] == '\0')
            {
                if (errorType == runtimeMcaErr)
                {
                    std::strncpy(data->SectionDescriptor[i].FruString,
                                 "ProcessorError", nineteen);
                    data->SectionDescriptor[i].FruString[nineteen] = '\0';
                }
                else if (errorType == runtimeDramErr)
                {
                    std::strncpy(data->SectionDescriptor[i].FruString,
                                 "DramCeccError", nineteen);
                    data->SectionDescriptor[i].FruString[nineteen] = '\0';
                }
            }
        }
        else if (errorType == runtimePcieErr)
        {
            data->SectionDescriptor[i].SectionOffset =
                sizeof(EFI_COMMON_ERROR_RECORD_HEADER) +
                (sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount) +
                (i * sizeof(EFI_AMD_PCIE_ERROR_DATA));

            data->SectionDescriptor[i].SectionLength =
                sizeof(EFI_AMD_PCIE_ERROR_DATA);

            data->SectionDescriptor[i].SectionType = gEfiPcieErrorSectionGuid;

            data->SectionDescriptor[i].Severity = severity[i];

            std::strcpy(data->SectionDescriptor[i].FruString, "PcieError");
        }

        data->SectionDescriptor[i].Revision = singleBit; // 1 = EPYC

        data->SectionDescriptor[i].Revision =
            ((((addcGenNumber3 & maxByte) << quadBit) | progId) << 8) |
            minorRevision;

        /* Bit 0 - If 1, the FRUId field contains valid information
         * Bit 1 - If 1, the FRUTxt field contains valid information*/
        data->SectionDescriptor[i].SecValidMask = tripleBit;

        /*Bit 0 - Primary: FRU identified in section is
                  associated with the error condition*/
        data->SectionDescriptor[i].SectionFlags = singleBit;
    }
}

template <typename PtrType>
std::string createFile(const std::shared_ptr<PtrType>& data,
                       const std::string_view& errorType, uint16_t sectionCount,
                       size_t& errCount, const std::string& node)
{
    static std::mutex index_file_mtx;
    std::unique_lock lock(index_file_mtx);

    std::string cperFileName;
    FILE* file;

    std::shared_ptr<McaRuntimeCperRecord> procPtr;
    std::shared_ptr<PcieRuntimeCperRecord> pciePtr;
    std::shared_ptr<FatalCperRecord> fatalPtr;

    if constexpr (std::is_same_v<PtrType, McaRuntimeCperRecord>)
    {
        procPtr = std::static_pointer_cast<McaRuntimeCperRecord>(data);
    }
    if constexpr (std::is_same_v<PtrType, PcieRuntimeCperRecord>)
    {
        pciePtr = std::static_pointer_cast<PcieRuntimeCperRecord>(data);
    }
    if constexpr (std::is_same_v<PtrType, FatalCperRecord>)
    {
        fatalPtr = std::static_pointer_cast<FatalCperRecord>(data);
    }

    cperFileName = getCperFilename(errCount);

    if (errorType == runtimeMcaErr)
    {
        cperFileName = "mca-runtime-" + cperFileName;
    }
    else if (errorType == runtimeDramErr)
    {
        cperFileName = "dram-runtime-" + cperFileName;
    }
    else if (errorType == runtimePcieErr)
    {
        cperFileName = "pcie-runtime-" + cperFileName;
    }

    if (node == "1" || node == "2")
    {
        cperFileName = "node" + node + "-" + cperFileName;
    }

    for (const auto& entry : std::filesystem::directory_iterator(RAS_DIR))
    {
        std::string filename = entry.path().filename().string();
        if (filename.size() >= cperFileName.size() &&
            filename.substr(filename.size() - cperFileName.size()) ==
                cperFileName)
        {
            std::filesystem::remove(entry.path());
        }
    }

    std::string cperFilePath = RAS_DIR + cperFileName;

    file = fopen(cperFilePath.c_str(), "w");

    if (file == nullptr)
    {
        lg2::error("Cper File open failed");
        return "";
    }
    if ((errorType == runtimeMcaErr) || (errorType == runtimeDramErr))
    {
        if ((procPtr) && (file != nullptr))
        {
            fwrite(&procPtr->Header, sizeof(EFI_COMMON_ERROR_RECORD_HEADER),
                   singleBit, file);

            fwrite(procPtr->SectionDescriptor,
                   sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount,
                   singleBit, file);

            fwrite(procPtr->McaErrorInfo,
                   sizeof(RUNTIME_ERROR_INFO) * sectionCount, singleBit, file);

            lg2::info("Generated runtime CPER file: {PATH}", "PATH",
                       cperFilePath);
        }
    }
    else if (errorType == fatalErr)
    {
        if ((fatalPtr) && (file != nullptr))
        {
            fwrite(&fatalPtr->Header, sizeof(EFI_COMMON_ERROR_RECORD_HEADER),
                   singleBit, file);

            fwrite(fatalPtr->SectionDescriptor,
                   sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount,
                   singleBit, file);

            fwrite(fatalPtr->ErrorRecord,
                   sizeof(EFI_AMD_FATAL_ERROR_DATA) * sectionCount, singleBit,
                   file);

            lg2::info("Generated Fatal CPER file: {PATH}", "PATH",
                       cperFilePath);
        }
    }
    else if (errorType == runtimePcieErr)
    {
        if ((pciePtr) && (file != nullptr))
        {
            fwrite(&pciePtr->Header, sizeof(EFI_COMMON_ERROR_RECORD_HEADER),
                   singleBit, file);
            fwrite(pciePtr->SectionDescriptor,
                   sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount,
                   singleBit, file);
            fwrite(pciePtr->PcieErrorData,
                   sizeof(EFI_AMD_PCIE_ERROR_DATA) * sectionCount, singleBit,
                   file);

            lg2::info("Generated runtime PCIe CPER file: {PATH}", "PATH",
                       cperFilePath);
        }
    }
    fclose(file);

    errCount++;

    if (errCount >= maxCperCount)
    {
        /*The maximum number of error files supported is 10.
          The counter will be rotated once it reaches max count*/
        errCount = (errCount % maxCperCount);
    }

    std::string indexFile = std::string(INDEX_FILE) + "_" + node;

    file = fopen(indexFile.c_str(), "w");
    if (file != nullptr)
    {
        fprintf(file, "%zu", errCount);
        fclose(file);
    }

    lock.unlock();

    return cperFilePath;
}

} // namespace cper
} // namespace util
} // namespace ras
} // namespace amd
