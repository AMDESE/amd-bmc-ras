#include "base_manager.hpp"

#include "utils/cper.hpp"
#include "utils/util.hpp"

extern "C"
{
#include "apml.h"
#include "esmi_cpuid_msr.h"
#include "linux/amd-apml.h"
}

#include <systemd/sd-journal.h>
#include <unistd.h>

#include <boost/asio/io_context.hpp>
#include <nlohmann/json.hpp>
#include <phosphor-logging/lg2.hpp>
#include <sdbusplus/bus/match.hpp>

#include <array>
#include <cstdio>
#include <fstream>
#include <memory>
#include <set>

constexpr size_t base16 = 16;
constexpr size_t maxByte = 0xFF;
constexpr uint32_t badData = 0xBAADDA7A;
// Mp0OutBndMsg (SBRMI 0x80-0x87) fallback record layout.
constexpr size_t mp0OutBndMsgContext = 3;
constexpr uint16_t mp0OutBndMsgBanks = 1;
// The eight SBRMI bytes are stored as 32-bit words, so the payload is 32 bytes.
constexpr uint16_t mp0OutBndMsgBytes = 32;
constexpr auto boardIdCommand = "/sbin/fw_printenv -n board_id 2>/dev/null";

// SBRMI::MP0OutBndMsg registers (0x80-0x87) reporting the ASP boot status.
// Offsets of MP0OutBndMsg0 (Status) and MP0OutBndMsg1 (Error Type ID).
constexpr size_t mp0OutBndMsg0Offset = 0;
constexpr size_t mp0OutBndMsg1Offset = 1;
constexpr uint8_t bootTimeErrorCode = 0xA1; // BOOT_TIME_ERROR_CODE
constexpr uint8_t bootErrTypeIdMask = 0x1F; // MP0OutBndMsg1[4:0]
// RasStatus[reset_ctrl_err]
constexpr uint8_t resetCtrlErrBit = 0x4;

namespace amd
{
namespace ras
{
namespace fs = std::filesystem;

constexpr std::string_view inventoryService =
    "xyz.openbmc_project.Inventory.Item.Cpu_info";
constexpr std::string_view inventoryInterface =
    "xyz.openbmc_project.Inventory.Item.Cpu";

void Manager::loadBoardId()
{
    // The board ID is stored as a hex string (e.g. "87") in the u-boot
    // environment and is reported as the Platform ID in the CPER header.
    boardId = 0;

    auto pipeCloser = [](FILE* fp) { pclose(fp); };
    std::unique_ptr<FILE, decltype(pipeCloser)> pipe(popen(boardIdCommand, "r"),
                                                     pipeCloser);
    if (!pipe)
    {
        lg2::error("Failed to run fw_printenv to read the board ID");
        return;
    }

    std::array<char, 32> buf{};
    if (fgets(buf.data(), static_cast<int>(buf.size()), pipe.get()) == nullptr)
    {
        lg2::error("Unable to read the board ID from fw_printenv");
        return;
    }

    try
    {
        boardId =
            static_cast<uint32_t>(std::stoul(buf.data(), nullptr, base16));
        lg2::info("Board ID = {VAL}", "VAL", lg2::hex, boardId);
    }
    catch (const std::exception& e)
    {
        lg2::error("Invalid board ID '{STR}': {ERR}", "STR", buf.data(), "ERR",
                   e.what());
    }
}

void Manager::getCpuSocketInfo()
{
    loadBoardId();

    // Try to copy the platform default file, throw exception if it fails
    try
    {
        std::filesystem::copy_file(
            SRC_PLATFORM_DEFAULT_FILE, PLATFORM_DEFAULT_FILE,
            std::filesystem::copy_options::overwrite_existing);
    }
    catch (const std::filesystem::filesystem_error& e)
    {
        lg2::error("Failed to copy platform default file : {ERROR}", "ERROR",
                   strerror(errno));
        throw std::runtime_error("Failed to copy platform default file");
    }

    std::ifstream file("/var/lib/platform-config/platform.json");

    if (!file.is_open())
    {
        file.open(PLATFORM_DEFAULT_FILE);
    }

    if (!file.is_open())
    {
        throw std::runtime_error("Unable to open platform config file");
    }

    if (file.peek() == std::ifstream::traits_type::eof())
    {
        throw std::runtime_error("Platform config file is empty");
    }

    nlohmann::json jsonData = nlohmann::json::parse(file);

    if (jsonData.contains("CpuCount"))
    {
        cpuCount = jsonData["CpuCount"];
    }
    else
    {
        throw std::runtime_error("Unable to read the CPU count");
    }

    if (node == "0")
    {
        for (size_t i = 0; i < cpuCount; i++)
        {
            socIndex.push_back(i);
        }
    }
    else
    {
        cpuCount = 1;
        size_t socNum = std::stoul(node) - 1;
        socIndex.push_back(socNum);
    }

    file.close();

    validateSocketTopology();

    cpuId = std::make_unique<CpuId[]>(cpuCount);

    uCode = std::make_unique<uint32_t[]>(cpuCount);
    std::memset(uCode.get(), 0, cpuCount * sizeof(uint32_t));

    ppin = std::make_unique<uint64_t[]>(cpuCount);
    std::memset(ppin.get(), 0, cpuCount * sizeof(uint64_t));

    inventoryPath = std::make_unique<std::string[]>(cpuCount);

    for (size_t i = 0; i < cpuCount; i++)
    {
        inventoryPath[i] = "/xyz/openbmc_project/inventory/system/processor/P" +
                           std::to_string(socIndex[i]);
    }

    amd::ras::config::Manager::AttributeValue uCodeVersion =
        configMgr.getAttribute("HarvestMicrocode");
    bool* uCodeVersionFlag = std::get_if<bool>(&uCodeVersion);

    amd::ras::config::Manager::AttributeValue harvestPpin =
        configMgr.getAttribute("HarvestPPIN");
    bool* harvestPpinFlag = std::get_if<bool>(&harvestPpin);

    if (*uCodeVersionFlag == true || *harvestPpinFlag == true)
    {
        sdbusplus::bus::bus bus = sdbusplus::bus::new_default();

        for (size_t i = 0; i < cpuCount; i++)
        {
            if (*uCodeVersionFlag == true)
            {
                try
                {
                    uint32_t microCode = amd::ras::util::getProperty<uint32_t>(
                        bus, inventoryService.data(), inventoryPath[i].c_str(),
                        inventoryInterface.data(), "Microcode");

                    uCode[i] = microCode;
                    lg2::info("Microcode = {VAL}", "VAL", lg2::hex, microCode);
                }
                catch (const std::exception& e)
                {
                    lg2::error("Failed to get Microcode property: {ERR}", "ERR",
                               e.what());
                }
            }

            if (*harvestPpinFlag == true)
            {
                try
                {
                    uint64_t ppinVal = amd::ras::util::getProperty<uint64_t>(
                        bus, inventoryService.data(), inventoryPath[i].c_str(),
                        inventoryInterface.data(), "Id");

                    ppin[i] = ppinVal;
                    lg2::info("PPIN = {VAL}", "VAL", lg2::hex, ppinVal);
                }
                catch (const std::exception& e)
                {
                    lg2::error("Failed to get PPIN property: {ERR}", "ERR",
                               e.what());
                }
            }
        }
    }
    amd::ras::util::cper::createIndexFile(errCount, node);
}

Manager::Manager(amd::ras::config::Manager& manager,
                 std::shared_ptr<sdbusplus::asio::connection>& systemBus,
                 std::string& node) :
    errCount(0), boardId(0), progId(1), recordId(1), configMgr(manager),
    rcd(nullptr), mcaPtr(nullptr), dramPtr(nullptr), pciePtr(nullptr),
    coreDebugDumpPtr(nullptr), node(node), whFamilyId(0), systemBus(systemBus)
{}

void Manager::subscribePmfwSignals()
{
    std::string pmfwPath = std::string(pmfwStatusPathPrefix) + node;

    std::string matchRule =
        "type='signal',interface='" + std::string(pmfwStatusInterface) +
        "',path='" + pmfwPath + "',member='" + std::string(pmfwStatusSignal) +
        "'";

    try
    {
        pmfwStatusMatch = std::make_unique<sdbusplus::bus::match_t>(
            static_cast<sdbusplus::bus_t&>(*systemBus), matchRule,
            [this](sdbusplus::message_t& msg) {
                bool ready = false;
                try
                {
                    msg.read(ready);
                }
                catch (const std::exception& e)
                {
                    lg2::error("Failed to read PMFW status signal for node "
                               "{NODE}: {ERROR}",
                               "NODE", node, "ERROR", e.what());
                    return;
                }

                lg2::info("PMFW status notification received for node {NODE}: "
                          "ready={READY}",
                          "NODE", node, "READY", ready);
                applyPmfwStatus(ready);
            });
    }
    catch (const std::exception& e)
    {
        lg2::error("Failed to subscribe to PMFW status signal on {PATH}: "
                   "{ERROR}",
                   "PATH", pmfwPath, "ERROR", e.what());
        return;
    }

    lg2::info("Subscribed to PMFW status signal on {PATH}", "PATH", pmfwPath);
}

void Manager::applyPmfwStatus(bool ready)
{
    if (ready)
    {
        // PMFW ready is signaled once the host is up, i.e. the boot succeeded
        clearBootTimeRecoveryCounter();
        pmfwReadyHandler();
    }
    else
    {
        pmfwNotReadyHandler();
    }
}

void Manager::reconcilePmfwState()
{
    // The PMFW status signal is transient. If the host is already powered on
    // when this service starts (e.g. a RAS restart while the host is running),
    // the ready notification may have been emitted and missed. Reconcile by
    // applying the ready state now. Platform initialization is idempotent, so
    // a subsequent ready signal is harmless.
    if (isHostPoweredOn())
    {
        lg2::info("Host already powered on at startup; reconciling PMFW ready "
                  "state for node {NODE}",
                  "NODE", node);
        applyPmfwStatus(true);
    }
}

void Manager::loadPlatformConfig()
{
    std::ifstream file("/var/lib/platform-config/platform.json");
    if (!file.is_open())
    {
        file.open(PLATFORM_DEFAULT_FILE);
    }

    if (!file.is_open())
    {
        throw std::runtime_error("Unable to open platform config file");
    }

    if (file.peek() == std::ifstream::traits_type::eof())
    {
        throw std::runtime_error("Platform config file is empty");
    }

    nlohmann::json jsonData = nlohmann::json::parse(file);

    if (jsonData.contains("Model"))
    {
        if (jsonData["Model"].is_array())
        {
            for (const auto& m : jsonData["Model"])
            {
                whModels.push_back(
                    std::stoi(m.get<std::string>(), nullptr, 16));
            }
        }
        else
        {
            std::string modelStr = jsonData["Model"];
            whModels.push_back(std::stoi(modelStr, nullptr, 16));
        }
    }

    if (jsonData.contains("FamilyID"))
    {
        std::string familyIdStr = jsonData["FamilyID"];
        whFamilyId = std::stoi(familyIdStr, nullptr, 16);
    }

    if (jsonData.contains("DebugLogID"))
    {
        for (const auto& id : jsonData["DebugLogID"])
        {
            blockId.push_back(static_cast<uint8_t>(id));
        }
    }

    if (jsonData.contains("DramCeccChannelMap"))
    {
        // One DIMM channel letter per UMC instance, indexed by UMC number.
        dramCeccChannelMap.clear();
        for (const auto& ch : jsonData["DramCeccChannelMap"])
        {
            std::string letter = ch.get<std::string>();
            dramCeccChannelMap.push_back(letter.empty() ? '\0' : letter[0]);
        }
    }
    else
    {
        lg2::error("DramCeccChannelMap missing in platform config");
    }

    file.close();
}

void Manager::currentHostStateMonitor()
{
    hostStateMatch = std::make_unique<sdbusplus::bus::match_t>(
        static_cast<sdbusplus::bus_t&>(*systemBus),
        "type='signal',member='PropertiesChanged', "
        "interface='org.freedesktop.DBus.Properties', "
        "arg0='xyz.openbmc_project.State.Host'",
        [this](sdbusplus::message::message& message) {
            std::string intfName;
            std::map<std::string, std::variant<std::string>> properties;

            try
            {
                message.read(intfName, properties);
            }
            catch (std::exception& e)
            {
                lg2::info("Unable to read host state");
                return;
            }
            if (properties.empty())
            {
                lg2::error("ERROR: Empty PropertiesChanged signal received");
                return;
            }

            // We only want to check for currentHostState
            if (properties.begin()->first != "CurrentHostState")
            {
                return;
            }
            std::string* currentHostState =
                std::get_if<std::string>(&(properties.begin()->second));
            if (currentHostState == nullptr)
            {
                lg2::error("currentHostState Property invalid");
                return;
            }

            bool hostOff = (*currentHostState ==
                            "xyz.openbmc_project.State.Host.HostState.Off");
            onHostStateChanged(hostOff);
        });
}

bool Manager::isHostPoweredOn()
{
    try
    {
        std::string hostService = "xyz.openbmc_project.State.Host" + node;
        std::string hostPath = "/xyz/openbmc_project/state/host" + node;

        sdbusplus::bus::bus bus = sdbusplus::bus::new_default();
        std::string currentHostState = amd::ras::util::getProperty<std::string>(
            bus, hostService.c_str(), hostPath.c_str(),
            "xyz.openbmc_project.State.Host", "CurrentHostState");

        return currentHostState !=
               "xyz.openbmc_project.State.Host.HostState.Off";
    }
    catch (const std::exception& e)
    {
        lg2::error("Failed to query host power state: {ERROR}", "ERROR",
                   e.what());
        return false;
    }
}

void Manager::handleFchError(uint8_t socNum)
{
    std::string rasErrMsg = "System hang while resetting in syncflood."
                            "Suggested next step is to do an additional manual "
                            "immediate reset";
    sd_journal_send("MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i", LOG_ERR,
                    "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                    "REDFISH_MESSAGE_ARGS=%s", rasErrMsg.c_str(), NULL);

    configMgr.incrementNoncorrectableOtherError(socNum);
    configMgr.updateErrorCountDbus();
    configMgr.saveErrorCounts();
}

uint16_t Manager::fatalSectionCount() const
{
    return static_cast<uint16_t>(cpuCount);
}

bool Manager::toLogicalIndex(uint8_t socNum, size_t& logicalIdx) const
{
    auto it = std::find(socIndex.begin(), socIndex.end(),
                        static_cast<size_t>(socNum));

    if (it == socIndex.end())
    {
        return false;
    }

    logicalIdx = static_cast<size_t>(std::distance(socIndex.begin(), it));
    return true;
}

std::string Manager::socketTopologyStr() const
{
    std::string topology;

    for (size_t soc : socIndex)
    {
        if (!topology.empty())
        {
            topology += ", ";
        }
        topology += "P" + std::to_string(soc);
    }

    return topology;
}

void Manager::validateSocketTopology() const
{
    if (cpuCount == 0)
    {
        throw std::runtime_error("CPU count is zero in the platform config");
    }

    if (socIndex.size() != cpuCount)
    {
        throw std::runtime_error(
            "Socket map holds " + std::to_string(socIndex.size()) +
            " entries for a CPU count of " + std::to_string(cpuCount));
    }

    std::set<size_t> seen;

    for (size_t soc : socIndex)
    {
        if (soc > maxByte)
        {
            throw std::runtime_error("Socket number P" + std::to_string(soc) +
                                     " is not addressable over APML");
        }

        if (!seen.insert(soc).second)
        {
            throw std::runtime_error("Socket P" + std::to_string(soc) +
                                     " is listed more than once in the "
                                     "configured topology");
        }
    }
}

void Manager::cleanupFatalCperRecord()
{
    fatalDescriptorsInitialized = false;
    if (rcd != nullptr)
    {
        if (rcd->SectionDescriptor != nullptr)
        {
            delete[] rcd->SectionDescriptor;
            rcd->SectionDescriptor = nullptr;
        }
        if (rcd->ErrorRecord != nullptr)
        {
            // Each element's mcaBanks unique_ptr frees its payload here.
            delete[] rcd->ErrorRecord;
            rcd->ErrorRecord = nullptr;
        }
        rcd = nullptr;
    }
}

void Manager::initFatalCperRecord(uint16_t sectionCount)
{
    uint32_t errorSeverity = 1;

    if (rcd->SectionDescriptor == nullptr)
    {
        rcd->SectionDescriptor = new EFI_ERROR_SECTION_DESCRIPTOR[sectionCount];
        std::memset(rcd->SectionDescriptor, 0,
                    sectionCount * sizeof(EFI_ERROR_SECTION_DESCRIPTOR));
    }

    if (rcd->ErrorRecord == nullptr)
    {
        rcd->ErrorRecord = new EFI_AMD_FATAL_ERROR_DATA[sectionCount]();
    }

    if (!fatalDescriptorsInitialized)
    {
        amd::ras::util::cper::dumpHeader(rcd, sectionCount, errorSeverity,
                                         fatalErr, boardId, recordId);
        amd::ras::util::cper::dumpErrorDescriptor(
            rcd, sectionCount, fatalErr, &errorSeverity, progId, socIndex);
        fatalDescriptorsInitialized = true;
    }
}

void Manager::processMcaBankSignatures(size_t sectionIdx, uint16_t numBanks)
{
    amd::ras::config::Manager::AttributeValue sigIdOffsetVal =
        configMgr.getAttribute("SigIdOffset");
    std::vector<std::string>* sigIDOffset =
        std::get_if<std::vector<std::string>>(&sigIdOffsetVal);

    uint32_t syndOffsetLo = std::stoul((*sigIDOffset)[0], nullptr, base16);
    uint32_t syndOffsetHi = std::stoul((*sigIDOffset)[1], nullptr, base16);
    uint32_t ipidOffsetLo = std::stoul((*sigIDOffset)[2], nullptr, base16);
    uint32_t ipidOffsetHi = std::stoul((*sigIDOffset)[3], nullptr, base16);
    uint32_t statusOffsetLo = std::stoul((*sigIDOffset)[4], nullptr, base16);
    uint32_t statusOffsetHi = std::stoul((*sigIDOffset)[5], nullptr, base16);

    AmdFatalErrorData& record = rcd->ErrorRecord[sectionIdx];
    for (uint16_t n = 0; n < numBanks; n++)
    {
        uint32_t mcaStatusLo = amd::ras::util::cper::fatalMcaDwordAt(
            record, n, statusOffsetLo / 4);
        uint32_t mcaStatusHi = amd::ras::util::cper::fatalMcaDwordAt(
            record, n, statusOffsetHi / 4);
        uint32_t mcaIpidLo =
            amd::ras::util::cper::fatalMcaDwordAt(record, n, ipidOffsetLo / 4);
        uint32_t mcaIpidHi =
            amd::ras::util::cper::fatalMcaDwordAt(record, n, ipidOffsetHi / 4);
        uint32_t mcaSyndLo =
            amd::ras::util::cper::fatalMcaDwordAt(record, n, syndOffsetLo / 4);
        uint32_t mcaSyndHi =
            amd::ras::util::cper::fatalMcaDwordAt(record, n, syndOffsetHi / 4);

        uint32_t mcaPspSynd1Lo = amd::ras::util::cper::fatalMcaDwordAt(
            record, n, mcaPspSynd1LoCode / 4);
        uint32_t mcaPspSynd1Hi = amd::ras::util::cper::fatalMcaDwordAt(
            record, n, mcaPspSynd1HiCode / 4);
        uint32_t mcaPspSynd2Lo = amd::ras::util::cper::fatalMcaDwordAt(
            record, n, mcaPspSynd2LoCode / 4);
        uint32_t mcaPspSynd2Hi = amd::ras::util::cper::fatalMcaDwordAt(
            record, n, mcaPspSynd2HiCode / 4);

        if ((mcaStatusHi & (1 << 25)) && (mcaStatusHi & (1 << 23)))
        {
            amd::ras::util::cper::populateSignatureId(
                rcd->ErrorRecord[sectionIdx], mcaSyndLo, mcaSyndHi, mcaIpidLo,
                mcaIpidHi, mcaStatusLo, mcaStatusHi);
        }

        constexpr size_t mcaConfigLoOffset = 0x20;
        constexpr uint32_t mcaFruTextInMcaBit = 9;
        uint32_t mcaConfigLo = amd::ras::util::cper::fatalMcaDwordAt(
            record, n, mcaConfigLoOffset / 4);
        bool hasFruText = ((mcaPspSynd1Lo != 0) || (mcaPspSynd1Hi != 0) ||
                           (mcaPspSynd2Lo != 0) || (mcaPspSynd2Hi != 0)) &&
                          ((mcaPspSynd1Lo & 0xFFU) != 0);

        if (((mcaConfigLo & (1U << mcaFruTextInMcaBit)) != 0) && hasFruText)
        {
            amd::ras::util::cper::populateFruStringPspSynd(
                rcd->SectionDescriptor[sectionIdx], mcaPspSynd1Lo,
                mcaPspSynd1Hi, mcaPspSynd2Lo, mcaPspSynd2Hi);
        }
    }
}

void Manager::clearBootTimeRecoveryCounter()
{
    uint32_t prev = bootTimeRecoveryAttempts.exchange(0);
    if (prev != 0)
    {
        lg2::info("PMFW is ready, host booted successfully. Boot-time error "
                  "recovery counter cleared (was {COUNT})",
                  "COUNT", prev);
    }
}

bool Manager::isBootTimeError(uint8_t socNum, uint8_t& errTypeId)
{
    // MP0OutBndMsg0/1 are read once by readMp0OutBndMsg() and cached here
    auto it = breakEventStatus.find(socNum);
    if (it == breakEventStatus.end())
    {
        lg2::error("Socket {SOC}: MP0OutBndMsg status was not harvested", "SOC",
                   socNum);
        return false;
    }

    const BreakEventStatus status = it->second;
    breakEventStatus.erase(it);

    if (!status.msg0.has_value())
    {
        return false;
    }

    lg2::info("Socket {SOC}: MP0OutBndMsg0 = {VAL}", "SOC", socNum, "VAL",
              lg2::hex, *status.msg0);

    if (*status.msg0 != bootTimeErrorCode)
    {
        return false;
    }

    errTypeId =
        status.msg1.has_value() ? (*status.msg1 & bootErrTypeIdMask) : 0;

    lg2::error(
        "Socket {SOC}: Boot-time fatal error reported by ASP. Error Type ID: {ID}",
        "SOC", socNum, "ID", lg2::hex, errTypeId);
    return true;
}

uint32_t Manager::getBootTimeRecoveryLimit()
{
    constexpr int64_t defaultLimit = 1;

    try
    {
        auto value = configMgr.getAttribute("BootTimeErrorRecoveryCount");
        if (const auto* limit = std::get_if<int64_t>(&value))
        {
            if (*limit >= 0)
            {
                return static_cast<uint32_t>(*limit);
            }
        }
    }
    catch (const std::exception& e)
    {
        lg2::debug("BootTimeErrorRecoveryCount not available, using default");
    }

    return static_cast<uint32_t>(defaultLimit);
}

void Manager::executeRecoveryAction(uint8_t rasStatus, uint8_t socNum)
{
    amd::ras::config::Manager::AttributeValue resetSignalVal =
        configMgr.getAttribute("ResetSignalType");
    std::string* resetSignal = std::get_if<std::string>(&resetSignalVal);

    amd::ras::config::Manager::AttributeValue systemRecoveryVal =
        configMgr.getAttribute("SystemRecoveryMode");
    std::string* systemRecovery = std::get_if<std::string>(&systemRecoveryVal);

    // Boot-time error recovery applies only when RasStatus[reset_ctrl_err]
    // is set and the recovery policy allows resetting the system.
    uint8_t errTypeId = 0;
    if ((rasStatus & resetCtrlErrBit) && systemRecovery != nullptr &&
        resetSignal != nullptr && *systemRecovery != "NO_RESET" &&
        isBootTimeError(socNum, errTypeId))
    {
        const uint32_t limit = getBootTimeRecoveryLimit();
        const uint32_t attempts = bootTimeRecoveryAttempts.load();

        if (attempts < limit)
        {
            bootTimeRecoveryAttempts.store(attempts + 1);

            std::string msg = std::format(
                "Boot-time error (Error Type ID 0x{:x}) detected. Triggering "
                "cold reset to recover (attempt {} of {}).",
                errTypeId, attempts + 1, limit);
            sd_journal_send("MESSAGE=%s", msg.c_str(), "PRIORITY=%i", LOG_ERR,
                            "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                            "REDFISH_MESSAGE_ARGS=%s", msg.c_str(), NULL);

            amd::ras::util::triggerColdReset(node, resetSignal);
        }
        else
        {
            std::string msg = std::format(
                "Boot-time error (Error Type ID 0x{:x}) persists after {} "
                "recovery attempt(s). Stopping recovery.",
                errTypeId, attempts);
            sd_journal_send("MESSAGE=%s", msg.c_str(), "PRIORITY=%i", LOG_ERR,
                            "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                            "REDFISH_MESSAGE_ARGS=%s", msg.c_str(), NULL);
        }
        return;
    }

    amd::ras::util::rasRecoveryAction(node, rasStatus, systemRecovery,
                                      resetSignal);
}

size_t Manager::readMp0OutBndMsg(uint8_t socNum,
                                 std::array<uint32_t, mp0OutBndMsgLen>& msg)
{
    size_t validBytes = 0;

    // Drop any stale boot status from a previous event on this socket
    breakEventStatus.erase(socNum);

    // ASP boot status captured from the successful reads below
    BreakEventStatus status;

    // On newer platforms (family > 1Ah) the BMC must finish well inside the
    // delay the firmware holds before the reset, so the retry budget is
    // deliberately small.
    const uint16_t retries =
        legacyPlatform ? mp0OutBndMsgLegacyRetries : mp0OutBndMsgRetries;

    for (size_t offset = 0; offset < mp0OutBndMsgLen; ++offset)
    {
        uint8_t regValue = 0;
        const uint32_t reg =
            static_cast<uint32_t>(mp0OutBndMsgBaseReg + offset);
        oob_status_t ret = esmi_oob_read_byte(socNum, reg, SBRMI, &regValue);

        if (ret != OOB_SUCCESS)
        {
            uint16_t retryCount = retries;
            while (retryCount > 0)
            {
                ret = esmi_oob_read_byte(socNum, reg, SBRMI, &regValue);
                if (ret == OOB_SUCCESS)
                {
                    break;
                }
                retryCount--;
                sleep(1);
            }
        }

        if (ret != OOB_SUCCESS)
        {
            lg2::error("Socket {SOC}: Failed to read register: {REGISTER}",
                       "SOC", socNum, "REGISTER", lg2::hex, reg);
            msg[offset] = badData;
            continue;
        }

        msg[offset] = regValue;
        validBytes++;

        if (offset == mp0OutBndMsg0Offset)
        {
            status.msg0 = regValue;
        }
        else if (offset == mp0OutBndMsg1Offset)
        {
            status.msg1 = regValue;
        }
    }

    // Cache the boot status so that the recovery action can decode it
    // without reading the registers again. A failed read leaves the field
    // empty.
    breakEventStatus[socNum] = status;

    return validBytes;
}

void Manager::logMp0OutBndMsg(
    uint8_t socNum, const std::array<uint32_t, mp0OutBndMsgLen>& msg) const
{
    // TODO: decode the "error logged in MCA" notice (category, code and the
    // bank to read) once the encoding is finalized in the Florence RAS
    // firmware architecture spec. Until then the notice is only logged and
    // every valid MCA bank is harvested.
    lg2::info("Socket {SOC}: Mp0OutBndMsg [{B0} {B1} {B2} {B3} {B4} {B5} {B6} "
              "{B7}]",
              "SOC", socNum, "B0", lg2::hex, msg[0], "B1", lg2::hex, msg[1],
              "B2", lg2::hex, msg[2], "B3", lg2::hex, msg[3], "B4", lg2::hex,
              msg[4], "B5", lg2::hex, msg[5], "B6", lg2::hex, msg[6], "B7",
              lg2::hex, msg[7]);
}

void Manager::harvestMp0OutBndMsg(
    uint8_t socNum, const std::array<uint32_t, mp0OutBndMsgLen>* notice)
{
    size_t sectionIdx = 0;
    if (!toLogicalIndex(socNum, sectionIdx))
    {
        lg2::error("Control plane error reported for socket P{SOC}, which is "
                   "not part of the configured topology [{TOPOLOGY}]. "
                   "Dropping the event.",
                   "SOC", socNum, "TOPOLOGY", socketTopologyStr());
        return;
    }

    const uint16_t sectionCount = fatalSectionCount();

    if (rcd == nullptr)
    {
        rcd = std::make_shared<FatalCperRecord>();
    }

    initFatalCperRecord(sectionCount);

    amd::ras::util::cper::dumpProcessorError(rcd, sectionIdx, cpuId,
                                             mp0OutBndMsgBanks);
    // dumpContext sets RegisterArraySize to the MCA payload length.
    if (!amd::ras::util::cper::dumpContext(rcd, mp0OutBndMsgBanks,
                                           mp0OutBndMsgBytes, sectionIdx, ppin,
                                           uCode, mp0OutBndMsgContext))
    {
        return;
    }

    for (uint16_t section = 0; section < sectionCount; ++section)
    {
        std::memset(rcd->SectionDescriptor[section].FruString, 0, 20);
        std::strncpy(rcd->SectionDescriptor[section].FruString, "SmnError", 19);
        rcd->SectionDescriptor[section].FruString[19] = '\0';
    }

    std::array<uint32_t, mp0OutBndMsgLen> msg{};
    if (notice != nullptr)
    {
        // The caller already read (and logged) the message. Do not read it
        // again, since every failed byte costs the retry budget.
        msg = *notice;
    }
    else
    {
        readMp0OutBndMsg(socNum, msg);
        if (!legacyPlatform)
        {
            logMp0OutBndMsg(socNum, msg);
        }
    }

    for (size_t offset = 0; offset < mp0OutBndMsgLen; ++offset)
    {
        amd::ras::util::cper::setFatalMcaDword(rcd->ErrorRecord[sectionIdx], 0,
                                               offset, msg[offset]);
    }
}

} // namespace ras
} // namespace amd
