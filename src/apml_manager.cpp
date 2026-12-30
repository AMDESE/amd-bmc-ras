#include "apml_manager.hpp"

#include "config_manager.hpp"
#include "oem_cper.hpp"
#include "utils/cper.hpp"
#include "utils/decode_service.hpp"
#include "utils/ppr_json.hpp"
#include "utils/util.hpp"

extern "C"
{
#include "esmi_cpuid_msr.h"
#include "esmi_rmi.h"
#include "esmi_tsi.h"
}

#include <nlohmann/json.hpp>
#include <phosphor-logging/lg2.hpp>
#include <phosphor-logging/log.hpp>

#include <unistd.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace amd
{
namespace ras
{
namespace apml
{
constexpr size_t sbrmiControlRegister = 0x1;
constexpr size_t sbrmiStatusRegister = 0x02;
constexpr size_t sysMgmtCtrlErr = 0x4;
constexpr size_t shutdownError = 0x40;

constexpr size_t socket0 = 0;
constexpr size_t socket1 = 1;

constexpr uint32_t badData = 0xBAADDA7A;
constexpr size_t epycProgSegId = 0x1;
constexpr size_t fatalError = 1;
constexpr size_t resetHangErr = 0x2;

constexpr size_t pollingMode = 0;
constexpr size_t interruptMode = 1;
constexpr size_t mcaErr = 0;
constexpr size_t dramCeccErr = 1;
constexpr size_t pcieErr = 2;
constexpr size_t chipSelNumPos = 21;
constexpr size_t mcaErrOverflow = 8;
constexpr size_t dramCeccErrOverflow = 16;
constexpr size_t pcieErrOverflow = 32;
constexpr size_t base16 = 16;
constexpr size_t byteMask = 0xFF;
constexpr size_t cfError = 0x6;

constexpr size_t mcaPspSynd1LoCode = 80;
constexpr size_t mcaPspSynd1HiCode = 84;
constexpr size_t mcaPspSynd2LoCode = 88;
constexpr size_t mcaPspSynd2HiCode = 92;
constexpr size_t offLo1 = 0;
constexpr size_t offHi1 = 4;
constexpr size_t offLo2 = 8;
constexpr size_t offHi2 = 12;
constexpr size_t copySize = 4;
// IA32/X64 MS Check structure ValidFields: bit 0 ErrorType, bit 1
// ProcessorContextCorrupt, bit 2 Uncorrected, bit 5 Overflow (UEFI N.2.4.2.3)
constexpr uint64_t msCheckValidBits = 0x27;
constexpr size_t crashdump = 1;
constexpr size_t shutdown = 2;
constexpr size_t breakEvent = 3;
constexpr uint16_t breakEventBanks = 1;
constexpr size_t index28 = 28;
// PCIe runtime error instance: dword 0 is the PMFW/MPRAS OOB AER payload
// header ([7:0] firmware severity, [23:16] root port). It is stored at
// PcieData[index28] (AMD OOB CPER layout, the first dword of the AER info
// area as ADDC expects it); the AER extended capability follows at
// PcieData[pcieAerIndex].
constexpr size_t pcieAerIndex = index28 + 1;
// The APML runtime error info request carries an 8-bit offset, so 0xFC is
// the last 4-byte aligned offset that can be addressed.
constexpr uint32_t maxRtErrOffset = 0xFC;
constexpr size_t blockId25 = 25;
constexpr size_t maxReportedMcaRecords = 64;
constexpr size_t mcaStatusLoIdx = 2;
constexpr size_t mcaStatusHiIdx = 3;
constexpr size_t mcaIpidLoIdx = 10;
constexpr size_t mcaIpidHiIdx = 11;
// CrashDumpData[] holds length32 banks of mcaDataBankLen 32-bit words
// (oem_cper.hpp). The 5Bh validity check returns 9-bit counts, so both have
// to be bounded before they index the CPER buffers. The 5Ch read takes a
// one-byte offset (0-255 bytes), so at most 64 32-bit words of a bank can be
// read; a longer length would wrap the offset and re-read words 0-63.
constexpr uint16_t maxMcaBanks = length32;
constexpr uint16_t maxMcaWords = 64;
static_assert(maxMcaWords <= mcaDataBankLen);
constexpr uint8_t mcaDebugLogId = 32;
// 6Ah (BMC_RAS_DELAY_RESET_ON_SYNCFLOOD_OVERRIDE) is limited to 5 accepted
// requests per boot instance and the value reverts to the BIOS setting after a
// reset. PMFW answers a refused request (6th request in the boot, delay below
// 5 minutes, request after a fatal error) with mailbox status 0x1, which the
// library returns as OOB_MAILBOX_CMD_ABORTED; the answer does not change until
// the host resets. So the override is sent once per boot and only transport
// errors are retried, at most 3 times, keeping the total below the limit.
constexpr int fatalDelayRetryMax = 3;
constexpr int fatalDelayRetrySecs = 30;
// Outcome of the override for the current host boot. /run survives a restart
// of this service but not a BMC reboot.
constexpr const char* fatalDelayStateFile = "/run/amd-ras/fatal-harvest-delay";
// While PMFW is not serving mailbox commands, retry the initialization and the
// early SBRMI alert unmask every platformInitRetrySec seconds, and log a
// failure only once every platformInitLogInterval attempts.
constexpr int64_t platformInitRetrySec = 1;
constexpr size_t platformInitLogInterval = 60;
// SBRMI::MP0OutBndMsg registers (0x80-0x87) read by harvestBreakEvent() report
// the ASP boot status: MP0OutBndMsg0 (status), MP0OutBndMsg1 (Error Type ID).
constexpr int mp0OutBndMsg0Offset = 0;
constexpr int mp0OutBndMsg1Offset = 1;
constexpr uint8_t bootTimeErrorCode = 0xA1; // BOOT_TIME_ERROR_CODE
constexpr uint8_t bootErrTypeIdMask = 0x1F; // MP0OutBndMsg1[4:0]

void writeOobRegister(uint8_t info, uint32_t reg, uint32_t value)
{
    oob_status_t ret;

    ret = esmi_oob_write_byte(info, reg, SBRMI, value);
    if (ret != OOB_SUCCESS)
    {
        lg2::error("Failed to write register: {REG}", "REG", lg2::hex, reg);
        return;
    }
    lg2::debug("Write to register {REGISTER} is successful", "REGISTER",
               lg2::hex, reg);
}

oob_status_t readOobRegister(uint8_t info, uint32_t reg, uint8_t* value)
{
    oob_status_t ret;
    uint16_t retryCount = 10;

    while (retryCount > 0)
    {
        ret = esmi_oob_read_byte(info, reg, SBRMI, value);
        if (ret == OOB_SUCCESS)
        {
            break;
        }

        lg2::error("Failed to read register: {REGISTER} Retrying\n", "REGISTER",
                   lg2::hex, reg);
        sleep(1);
        retryCount--;
    }
    if (ret != OOB_SUCCESS)
    {
        lg2::error("Failed to read register: {REGISTER}\n", "REGISTER",
                   lg2::hex, reg);
    }

    return ret;
}

Manager::Manager(amd::ras::config::Manager& manager,
                 boost::asio::io_context& io, std::string& node) :
    amd::ras::Manager(manager, node), progId(1), recordId(1),
    watchdogTimerCounter(0), io(io), apmlInitialized(false),
    platformInitialized(false), runtimeErrPollingSupported(false),
    cfErrorReceived(false), McaErrorPollingEvent(nullptr),
    DramCeccErrorPollingEvent(nullptr), PcieAerErrorPollingEvent(nullptr),
    mcaErrorHarvestMtx(), dramErrorHarvestMtx(), pcieErrorHarvestMtx(),
    conn(std::make_shared<sdbusplus::asio::connection>(io)),
    fatalDelayRetryTimer(io), fatalDelayRetryCount(0),
    platformInitRetryTimer(io), unmaskRetryTimer(io)
{}

void Manager::currentHostStateMonitor()
{
    static auto match = sdbusplus::bus::match_t(
        *conn,
        "type='signal',member='PropertiesChanged', "
        "interface='org.freedesktop.DBus.Properties', "
        "arg0='xyz.openbmc_project.State.Host'",
        [this](sdbusplus::message_t& message) {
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

            apmlInitialized = false;
            cfErrorReceived = false;
            cfLatchLogged = false;

            if (*currentHostState ==
                "xyz.openbmc_project.State.Host.HostState.Off")
            {
                resetFatalHarvestDelay();

                // Nothing to initialize while the host is off. The next
                // power-on starts the initialization and the unmask again.
                initRetryGeneration++;
                unmaskRetryGeneration++;
                platformInitRetryTimer.cancel();
                unmaskRetryTimer.cancel();
                platformInitAttempts = 0;
                unmaskAttempts = 0;
            }
            else
            {
                lg2::info("Current host state monitor changed");

                // A host reset can restore the SBRMI alert mask. Unmask it now
                // so a boot-time error is not missed while PMFW is not ready
                // (after such an error PMFW may never become ready).
                unmaskSbrmiAlertEarly();

                // Wait for PMFW without blocking the io loop: a retry timer
                // replaces the former sleep loop, so APML alerts are handled
                // in the meantime.
                initializeWhenReady(InitTrigger::hostOn);
            }
        });
}

bool Manager::platformInitialize()
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    struct processor_info platInfo[1];

    if (platformInitialized == false)
    {
        // A single attempt: this runs on the io_context thread and must not
        // wait for the processor to answer. The caller retries from a timer.
        uint8_t socNum = 0;

        ret = esmi_get_processor_info(socNum, platInfo);

        if (ret != OOB_SUCCESS)
        {
            return false;
        }

        familyId = platInfo->family;

        if (ret == OOB_SUCCESS)
        {
            bool modelMatch = std::find(whModels.begin(), whModels.end(),
                                        platInfo->model) != whModels.end();
            if ((platInfo->family == whFamilyId) && modelMatch)
            {
                currentHostStateMonitor();
                for (size_t i : socIndex)
                {
                    clearSbrmiAlertMask(i);
                }

                runTimeErrorPolling();

                runtimeErrPollingSupported = true;
            }
            else
            {
                throw std::runtime_error(std::format(
                    "This program is not supported for the family = 0x{:x} model = 0x{:x}\n",
                    platInfo->family, platInfo->model));
            }

            platformInitialized = true;
            apmlInitialized = true;

            if (runtimeErrPollingSupported)
            {
                setFatalHarvestDelayOnServiceStart();
            }
        }
        else
        {
            lg2::error("Failed to perform platform initialization");
        }
    }
    else
    {
        lg2::info("Platform already initialized. Re-initializing after warm "
                  "reset or host state change");
        apmlInitialized = true;

        // Soft repairs do not survive the host reset
        amd::ras::util::ppr::resetRuntimePprHistory();

        for (size_t i : socIndex)
        {
            clearSbrmiAlertMask(i);
        }

        if (runtimeErrPollingSupported == true)
        {
            lg2::info("Setting MCA and DRAM OOB Config");

            setMcaOobConfig();

            lg2::info("Setting MCA and DRAM Error threshold");

            setMcaErrThreshold();

            lg2::info("Setting PCIe OOB Config");

            setPcieOobConfig();

            lg2::info("Setting PCIe Error threshold");

            setPcieErrThreshold();

            // 6Ah is sent once per boot after BIOS post complete: the BIOS sets
            // its own delay during POST, and each request counts towards the
            // CPU limit of 5 per boot.

            // Re-arm runtime polling timers that were cancelled during
            // control fabric error handling or host power-off. The first
            // initialization above starts them via runTimeErrorPolling().
            lg2::info("Re-arming runtime error polling timers");
            runTimeErrorPolling();
        }
    }

    return true;
}

void Manager::initializeWhenReady(InitTrigger trigger)
{
    // A new request replaces a pending retry
    platformInitRetryTimer.cancel();
    const uint32_t generation = ++initRetryGeneration;

    // Guard against exceptions (e.g. unsupported family) so the service keeps
    // running to handle APML alerts; this now also runs from the retry timer.
    bool initialized = false;
    try
    {
        initialized = tryPlatformInitialize(trigger);
    }
    catch (const std::exception& e)
    {
        lg2::error("Platform initialization failed: {ERROR}", "ERROR",
                   e.what());
        return;
    }

    if (initialized)
    {
        if (platformInitAttempts > 0)
        {
            lg2::info("Platform initialization completed after {COUNT} "
                      "retries",
                      "COUNT", platformInitAttempts);
        }
        platformInitAttempts = 0;
        return;
    }

    // PMFW is not serving mailbox commands yet. Do not wait here: retry from
    // a timer so the APML alert handling keeps running in the meantime.
    if ((platformInitAttempts % platformInitLogInterval) == 0)
    {
        lg2::info("PMFW not answering yet, retrying the platform "
                  "initialization (attempt {ATTEMPT})",
                  "ATTEMPT", platformInitAttempts + 1);
    }
    platformInitAttempts++;

    // SB-TSI shares APML_ALERT_L: a temperature alert latched while PMFW does
    // not answer would hold the pin and hide a RAS alert edge. Normally
    // clearSbrmiAlertMask() releases it once PMFW answers; until then the
    // read-to-clear SBTSIx02 is read on each attempt.
    for (size_t i : socIndex)
    {
        uint8_t tsiStatus = 0;
        if ((read_sbtsi_status(static_cast<uint8_t>(i), &tsiStatus) ==
             OOB_SUCCESS) &&
            (tsiStatus != 0))
        {
            lg2::info("Socket {SOC}: Cleared latched SB-TSI alert while "
                      "waiting for PMFW. SBTSIx02 was {STS}",
                      "SOC", i, "STS", lg2::hex, tsiStatus);
        }
    }

    platformInitRetryTimer.expires_after(
        std::chrono::seconds(platformInitRetrySec));
    platformInitRetryTimer.async_wait(
        [this, trigger, generation](const boost::system::error_code& ec) {
            if (ec)
            {
                if (ec != boost::asio::error::operation_aborted)
                {
                    lg2::error("Platform init retry timer error: {MSG}", "MSG",
                               ec.message().c_str());
                }
                return;
            }
            if (generation != initRetryGeneration)
            {
                // Replaced by a newer request or cancelled by the host
                // power-off after this wait had already completed
                return;
            }
            initializeWhenReady(trigger);
        });
}

bool Manager::tryPlatformInitialize(InitTrigger trigger)
{
    uint32_t dataOut = 0;
    oob_status_t ret = get_bmc_ras_oob_config(0, &dataOut);

    // As the former service start loop: a PMFW without the OOB config command
    // is detected through the processor info. Also used when a host power-on
    // arrives before the first initialization completed.
    if (((trigger == InitTrigger::serviceStart) || !platformInitialized) &&
        (ret == OOB_MAILBOX_CMD_UNKNOWN))
    {
        ret = esmi_get_processor_info(0, plat_info);
    }

    if (ret != OOB_SUCCESS)
    {
        return false;
    }

    if (trigger == InitTrigger::serviceStart)
    {
        lg2::info("PLATFORM INIT");
    }

    if (!platformInitialize())
    {
        return false;
    }

    if (trigger == InitTrigger::hostOn)
    {
        watchdogTimerCounter = 0;
    }

    if (!cpuIdsRead)
    {
        readCpuIds();
        cpuIdsRead = true;
    }

    return true;
}

void Manager::readCpuIds()
{
    /*Read CpuID*/
    for (size_t i = 0; i < cpuCount; i++)
    {
        uint32_t coreId = 0;
        oob_status_t ret;
        cpuId[i].eax = 1;
        cpuId[i].ebx = 0;
        cpuId[i].ecx = 0;
        cpuId[i].edx = 0;

        ret = esmi_oob_cpuid(socIndex[i], coreId, &cpuId[i].eax, &cpuId[i].ebx,
                             &cpuId[i].ecx, &cpuId[i].edx);

        if (ret)
        {
            lg2::error("Failed to get the CPUID for socket {CPU}", "CPU", i);
        }
    }
}

void Manager::deactivateRuntimeErrorPolling()
{
    lg2::info("Deactivating runtime error polling (control fabric error)");

    if (McaErrorPollingEvent != nullptr)
    {
        McaErrorPollingEvent->cancel();
    }
    if (DramCeccErrorPollingEvent != nullptr)
    {
        DramCeccErrorPollingEvent->cancel();
    }
    if (PcieAerErrorPollingEvent != nullptr)
    {
        PcieAerErrorPollingEvent->cancel();
    }
}

void Manager::mcaErrorPollingHandler(int64_t* pollingPeriod)
{
    amd::ras::config::Manager::AttributeValue mcaPolling =
        configMgr.getAttribute("McaPollingEn");
    bool* mcaPollingEn = std::get_if<bool>(&mcaPolling);
    if (*mcaPollingEn == true)
    {
        runTimeErrorInfoCheck(mcaErr, pollingMode);
    }
    if (McaErrorPollingEvent != nullptr)
    {
        delete McaErrorPollingEvent;
    }
    McaErrorPollingEvent = new boost::asio::steady_timer(
        io, std::chrono::seconds(*pollingPeriod));

    McaErrorPollingEvent->async_wait(
        [this](const boost::system::error_code ec) {
            if (ec)
            {
                if (ec == boost::asio::error::operation_aborted)
                {
                    lg2::debug("MCA polling timer canceled during shutdown");
                    return;
                }
                lg2::error("fd handler error failed: {MSG}", "MSG",
                           ec.message().c_str());
                return;
            }
            amd::ras::config::Manager::AttributeValue mcaPolling =
                configMgr.getAttribute("McaPollingPeriod");
            int64_t* mcaPollingPeriod = std::get_if<int64_t>(&mcaPolling);
            mcaErrorPollingHandler(mcaPollingPeriod);
        });
}

void Manager::dramCeccErrorPollingHandler(int64_t* pollingPeriod)
{
    amd::ras::config::Manager::AttributeValue dramCeccPolling =
        configMgr.getAttribute("DramCeccPollingEn");
    bool* dramCeccPollingEn = std::get_if<bool>(&dramCeccPolling);

    if (*dramCeccPollingEn == true)
    {
        runTimeErrorInfoCheck(dramCeccErr, pollingMode);
    }

    if (DramCeccErrorPollingEvent != nullptr)
        delete DramCeccErrorPollingEvent;

    DramCeccErrorPollingEvent = new boost::asio::steady_timer(
        io, std::chrono::seconds(*pollingPeriod));

    DramCeccErrorPollingEvent->async_wait(
        [this](const boost::system::error_code ec) {
            if (ec)
            {
                if (ec == boost::asio::error::operation_aborted)
                {
                    lg2::debug("DRAM polling timer canceled during shutdown");
                    return;
                }
                lg2::error("fd handler error failed: {MSG}", "MSG",
                           ec.message().c_str());
                return;
            }

            amd::ras::config::Manager::AttributeValue dramCeccPolling =
                configMgr.getAttribute("DramCeccPollingPeriod");
            int64_t* dramCeccPollingPeriod =
                std::get_if<int64_t>(&dramCeccPolling);

            dramCeccErrorPollingHandler(dramCeccPollingPeriod);
        });
}

void Manager::pcieAerErrorPollingHandler(int64_t* pollingPeriod)
{
    amd::ras::config::Manager::AttributeValue pcieAerPolling =
        configMgr.getAttribute("PcieAerPollingEn");
    bool* pcieAerPollingEn = std::get_if<bool>(&pcieAerPolling);

    if (*pcieAerPollingEn == true)
    {
        runTimeErrorInfoCheck(pcieErr, pollingMode);
    }

    if (PcieAerErrorPollingEvent != nullptr)
        delete PcieAerErrorPollingEvent;

    PcieAerErrorPollingEvent = new boost::asio::steady_timer(
        io, std::chrono::seconds(*pollingPeriod));

    PcieAerErrorPollingEvent->async_wait(
        [this](const boost::system::error_code ec) {
            if (ec)
            {
                if (ec == boost::asio::error::operation_aborted)
                {
                    lg2::debug("PCIe polling timer canceled during shutdown");
                    return;
                }
                lg2::error("fd handler error failed: {MSG}", "MSG",
                           ec.message().c_str());
                return;
            }

            amd::ras::config::Manager::AttributeValue pcieAerPolling =
                configMgr.getAttribute("PcieAerPollingPeriod");
            int64_t* pcieAerPollingPeriod =
                std::get_if<int64_t>(&pcieAerPolling);

            pcieAerErrorPollingHandler(pcieAerPollingPeriod);
        });
}

void Manager::init()
{
    lg2::info("APML MANAGER INIT");

    getCpuSocketInfo();

    // Try to copy the GPIO config file, throw exception if it fails
    try
    {
        std::string srcPath =
            "/usr/share/bmc-ras/amd_ras_gpio_config" + node + ".json";
        std::string destPath =
            "/var/lib/bmc-ras/amd_ras_gpio_config" + node + ".json";

        std::filesystem::copy_file(
            srcPath, destPath,
            std::filesystem::copy_options::overwrite_existing);
    }
    catch (const std::filesystem::filesystem_error& e)
    {
        lg2::error("Failed to copy gpio config file : {ERROR}", "ERROR",
                   strerror(errno));
        throw std::runtime_error("Failed to copy gpio config file");
    }

    // The platform config is read before the first initialization attempt,
    // which needs the family and models. Waiting for PMFW is done by
    // initializeWhenReady() at the end, without blocking.
    std::ifstream file("/var/lib/platform-config/platform.json");
    if (!file.is_open())
    {
        file.open(PLATFORM_DEFAULT_FILE);
    }

    nlohmann::json jsonData = nlohmann::json::parse(file);

    if (jsonData.contains("Model"))
    {
        const auto& modelVal = jsonData["Model"];
        if (modelVal.is_array())
        {
            for (const auto& m : modelVal)
            {
                std::string modelStr = m.get<std::string>();
                whModels.push_back(std::stoi(modelStr, nullptr, 16));
            }
        }
        else
        {
            std::string modelStr = modelVal.get<std::string>();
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

    file.close();

    static auto match = sdbusplus::bus::match_t(
        *conn,
        "type='signal',member='PropertiesChanged', "
        "interface='org.freedesktop.DBus.Properties', "
        "arg0='xyz.openbmc_project.State.Watchdog'",
        [this](sdbusplus::message_t& message) {
            std::string intfName;
            std::map<std::string, std::variant<bool, std::string, uint64_t>>
                properties;

            try
            {
                message.read(intfName, properties);
            }
            catch (std::exception& e)
            {
                lg2::error("Unable to read watchdog state");
                return;
            }
            if (properties.empty())
            {
                lg2::error("Empty PropertiesChanged signal received");
                return;
            }

            auto enabledIt = properties.find("Enabled");
            if (enabledIt == properties.end())
            {
                return;
            }

            bool* currentTimerEnable =
                std::get_if<bool>(&(enabledIt->second));

            if (currentTimerEnable == nullptr)
            {
                return;
            }

            if (*currentTimerEnable == false)
            {
                sdbusplus::bus_t bus = sdbusplus::bus::new_default();
                std::string currentTimerUse =
                    amd::ras::util::getProperty<std::string>(
                        bus, "xyz.openbmc_project.Watchdog",
                        "/xyz/openbmc_project/watchdog/host0",
                        "xyz.openbmc_project.State.Watchdog",
                        "CurrentTimerUse");

                if (currentTimerUse ==
                    "xyz.openbmc_project.State.Watchdog.TimerUse.BIOSFRB2")
                {
                    cfErrorReceived = false;
                    cfLatchLogged = false;
                    watchdogTimerCounter++;

                    // BIOS post complete: the host booted, so a later
                    // boot-time error gets the full recovery budget again.
                    if (bootTimeRecoveryAttempts != 0)
                    {
                        lg2::info("BIOS post complete. Boot-time error "
                                  "recovery counter cleared (was {COUNT})",
                                  "COUNT", bootTimeRecoveryAttempts);
                        bootTimeRecoveryAttempts = 0;
                    }

                    // Soft repairs do not survive the host reset
                    amd::ras::util::ppr::resetRuntimePprHistory();

                    lg2::info("BIOS post complete. Clearing SBRMI alert mask");
                    for (size_t i : socIndex)
                    {
                        clearSbrmiAlertMask(i);
                    }

                    lg2::info(
                        "BIOS post complete. Setting MCA and DRAM OOB config");
                    setMcaOobConfig();

                    lg2::info(
                        "BIOS post complete. Setting MCA and DRAM error threshold");
                    setMcaErrThreshold();

                    lg2::info("BIOS post complete. Setting PCIE OOb config");
                    setPcieOobConfig();

                    lg2::info("Setting PCIE Error threshold");
                    setPcieErrThreshold();

                    // A new boot (warm or cold): the CPU accepts overrides again
                    // and its delay is back to the BIOS setting.
                    resetFatalHarvestDelay();
                    lg2::info("Setting fatal harvest delay override");
                    setFatalHarvestDelay();

                    if (runtimeErrPollingSupported)
                    {
                        lg2::info(
                            "Re-arming runtime error polling after warm reset");
                        runTimeErrorPolling();
                    }
                }
            }
        });

    // Watch the host power state from the start, so a power-on (or the
    // RSMRST recovery of a boot-time error) is seen even when PMFW does not
    // answer at service start. platformInitialize() registers the same match
    // (once).
    currentHostStateMonitor();

    // One initialization attempt now; while PMFW does not answer (host off,
    // or a boot-time error) it is retried from a timer, and the service goes
    // on to arm the APML alert lines in configure(). The CPUIDs are read once
    // the initialization completes.
    initializeWhenReady(InitTrigger::serviceStart);
}

void Manager::configure()
{
    std::string gpioConfigFile =
        "/var/lib/bmc-ras/amd_ras_gpio_config" + node + ".json";

    std::ifstream jsonFile(gpioConfigFile);
    if (!jsonFile.is_open())
    {
        throw std::runtime_error(
            "Failed to open GPIO config file: " + gpioConfigFile);
    }

    nlohmann::json config;
    jsonFile >> config;
    jsonFile.close();

    std::vector<std::string> socketNames;
    gpioLines.resize(cpuCount);

    if (config.contains("GPIO_ALERT_LINES"))
    {
        socketNames =
            config["GPIO_ALERT_LINES"].get<std::vector<std::string>>();
    }
    else
    {
        throw std::runtime_error(
            "Failed to read GPIO_ALERT_LINES from gpio_config.json file");
    }

    gpioEventDescriptors.reserve(cpuCount);

    for (size_t i = 0; i < cpuCount; ++i)
    {
        gpioEventDescriptors.emplace_back(io);

        requestGPIOEvents(socketNames[i], gpioLines[i],
                          gpioEventDescriptors[i]);

        if (gpioEventDescriptors[i].is_open())
        {
            armAlertWait(gpioEventDescriptors[i], gpioLines[i], socIndex[i]);
        }
    }

    // Unmask APML_ALERT_L now that the alert lines are armed, without waiting
    // for PMFW, so a boot-time error raised before PMFW is ready is delivered.
    unmaskSbrmiAlertEarly();
}

void Manager::clearSbrmiAlertMask(uint8_t socNum)
{
    lg2::info("Clearing SBRMI alert mask for socket {SOC}", "SOC", socNum);
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    uint8_t buffer;
    size_t retryCount = 10;

    while (retryCount > 0)
    {
        ret = esmi_oob_read_byte(socNum, sbrmiControlRegister, SBRMI, &buffer);
        if (ret == OOB_SUCCESS)
        {
            break;
        }

        lg2::error("Failed to read register: {REGISTER} Retrying\n", "REGISTER",
                   lg2::hex, sbrmiControlRegister);
        sleep(1);
        retryCount--;
    }
    if (ret != OOB_SUCCESS)
    {
        lg2::error("Failed to read register: {REGISTER}\n", "REGISTER",
                   lg2::hex, sbrmiControlRegister);
        return;
    }

    buffer = buffer & 0xBE;

    ret = esmi_oob_write_byte(socNum, sbrmiControlRegister, SBRMI, buffer);
    if (ret != OOB_SUCCESS)
    {
        lg2::error("Failed to write register: {REG}", "REG", lg2::hex,
                   sbrmiControlRegister);
        return;
    }

    lg2::debug("Write to register {REGISTER} is successful", "REGISTER",
               lg2::hex, sbrmiControlRegister);

    for (size_t i = 0; i < sizeof(alert_status); i++)
    {
        ret = esmi_oob_read_byte(socNum, alert_status[i], SBRMI, &buffer);

        if (ret == OOB_SUCCESS)
        {
            if ((buffer & byteMask) != 0)
            {
                lg2::info(
                    "Socket {SOC} : MCE Stat of SBRMIx[0x{REG}] is set to 0x{DATA}",
                    "SOC", socNum, "REG", lg2::hex, alert_status[i], "DATA",
                    lg2::hex, buffer);

                buffer = buffer & byteMask;

                ret =
                    esmi_oob_write_byte(socNum, alert_status[i], SBRMI, buffer);

                if (ret != OOB_SUCCESS)
                {
                    lg2::error("Failed to write register: {REG}", "REG",
                               lg2::hex, alert_status[i]);
                    return;
                }
            }
        }
        else
        {
            lg2::info("Socket {SOC}: Failed to read SBRMIx[0x{REG}] ", "SOC",
                      socNum, "REG", lg2::hex, alert_status[i]);
        }
    }

    // SB-TSI shares APML_ALERT_L with SB-RMI. A temperature alert latched
    // during boot (low threshold 0 C) holds the pin low, so the next RAS
    // alert gives no falling edge. SBTSIx02 is read-to-clear.
    uint8_t tsiStatus = 0;
    if (read_sbtsi_status(socNum, &tsiStatus) == OOB_SUCCESS)
    {
        if (tsiStatus != 0)
        {
            lg2::info(
                "Socket {SOC}: Cleared latched SB-TSI alert. SBTSIx02 was {STS}",
                "SOC", socNum, "STS", lg2::hex, tsiStatus);
        }
    }
    else
    {
        lg2::error("Socket {SOC}: Failed to read SBTSIx02 status", "SOC",
                   socNum);
    }

    // A RAS event raised while the alert was not seen (SBRMIx02 bit 3 or
    // SBRMIx4C set) is harvested here instead of being cleared. decodeInterrupt
    // clears SBRMIx02 bit 3 and SBRMIx4C.
    uint8_t sbrmiStatus = 0;
    uint8_t rasStatus = 0;
    if (read_sbrmi_status(socNum, &sbrmiStatus) != OOB_SUCCESS)
    {
        lg2::error("Socket {SOC}: Failed to read SBRMIx02 status", "SOC",
                   socNum);
    }
    else
    {
        // APML answers, so the runtime error mailbox can be used. On the
        // first platformInitialize() this runs before apmlInitialized is set.
        apmlInitialized = true;
    }
    if (read_sbrmi_ras_status(socNum, &rasStatus) != OOB_SUCCESS)
    {
        lg2::error("Socket {SOC}: Failed to read SBRMIx4C status", "SOC",
                   socNum);
    }
    if ((sbrmiStatus & 0x08) || rasStatus)
    {
        lg2::info(
            "Socket {SOC}: Pending RAS alert found (SBRMIx02 {STS}, SBRMIx4C {RAS}). Harvesting it",
            "SOC", socNum, "STS", lg2::hex, sbrmiStatus, "RAS", lg2::hex,
            rasStatus);
        if (rcd == nullptr)
        {
            rcd = std::make_shared<FatalCperRecord>();
        }
        decodeInterrupt(socNum);
    }

    // PMFW raises no new runtime error alert while a valid instance of the
    // same category is still queued. Drain what is left.
    runTimeErrorInfoCheck(mcaErr, interruptMode);
    runTimeErrorInfoCheck(dramCeccErr, interruptMode);
    runTimeErrorInfoCheck(pcieErr, interruptMode);
}

bool Manager::isBootTimeError(uint8_t socNum, uint8_t& errTypeId)
{
    // MP0OutBndMsg0/1 were read by harvestBreakEvent() and kept here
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
    constexpr uint32_t defaultLimit = 1;
    // MaxBoundLimit of BootTimeErrorRecoveryCount in ras_config.json
    constexpr int64_t maxLimit = 10;

    try
    {
        auto value = configMgr.getAttribute("BootTimeErrorRecoveryCount");
        if (const auto* limit = std::get_if<int64_t>(&value))
        {
            if (*limit >= 0)
            {
                return static_cast<uint32_t>(std::min(*limit, maxLimit));
            }
        }
    }
    catch (const std::exception&)
    {
        // A config file kept from an older image has no such attribute
        lg2::info("BootTimeErrorRecoveryCount not configured, using {LIMIT}",
                  "LIMIT", defaultLimit);
    }

    return defaultLimit;
}

void Manager::executeRecoveryAction(uint8_t rasStatus, uint8_t socNum)
{
    amd::ras::config::Manager::AttributeValue resetSignalVal =
        configMgr.getAttribute("ResetSignalType");
    std::string* resetSignal = std::get_if<std::string>(&resetSignalVal);

    amd::ras::config::Manager::AttributeValue systemRecoveryVal =
        configMgr.getAttribute("SystemRecoveryMode");
    std::string* systemRecovery = std::get_if<std::string>(&systemRecoveryVal);

    // Boot-time error recovery applies only when RasStatus[reset_ctrl_err] is
    // set and the recovery policy allows resetting the system.
    uint8_t errTypeId = 0;
    if ((rasStatus & sysMgmtCtrlErr) && (systemRecovery != nullptr) &&
        (resetSignal != nullptr) && (*systemRecovery != "NO_RESET") &&
        isBootTimeError(socNum, errTypeId))
    {
        const uint32_t limit = getBootTimeRecoveryLimit();
        const uint32_t attempts = bootTimeRecoveryAttempts;

        if (attempts < limit)
        {
            bootTimeRecoveryAttempts = attempts + 1;

            const std::string msg = std::format(
                "Boot-time error (Error Type ID 0x{:x}) detected. Triggering "
                "cold reset to recover (attempt {} of {}).",
                errTypeId, attempts + 1, limit);
            lg2::error("Socket {SOC}: {MSG}", "SOC", socNum, "MSG", msg);
            amd::ras::util::postRedfishEvent(
                "OpenBMC.0.1.CPUError", msg,
                "xyz.openbmc_project.Logging.Entry.Level.Critical");

            amd::ras::util::triggerColdReset(resetSignal);
        }
        else
        {
            const std::string msg = std::format(
                "Boot-time error (Error Type ID 0x{:x}) persists after {} "
                "recovery attempt(s). Stopping recovery.",
                errTypeId, attempts);
            lg2::error("Socket {SOC}: {MSG}", "SOC", socNum, "MSG", msg);
            amd::ras::util::postRedfishEvent(
                "OpenBMC.0.1.CPUError", msg,
                "xyz.openbmc_project.Logging.Entry.Level.Critical");
        }
        return;
    }

    amd::ras::util::rasRecoveryAction(node, rasStatus, systemRecovery,
                                      resetSignal);
}

bool Manager::unmaskSbrmiAlert(uint8_t socNum, bool logFailure)
{
    uint8_t buffer = 0;

    oob_status_t ret =
        esmi_oob_read_byte(socNum, sbrmiControlRegister, SBRMI, &buffer);
    if (ret != OOB_SUCCESS)
    {
        if (logFailure)
        {
            lg2::error("Socket {SOC}: Failed to read register: {REGISTER}",
                       "SOC", socNum, "REGISTER", lg2::hex,
                       sbrmiControlRegister);
        }
        return false;
    }

    // Same mask bits as clearSbrmiAlertMask(); the alert status registers are
    // left untouched so a latched error is still harvested.
    buffer = buffer & 0xBE;

    ret = esmi_oob_write_byte(socNum, sbrmiControlRegister, SBRMI, buffer);
    if (ret != OOB_SUCCESS)
    {
        if (logFailure)
        {
            lg2::error("Socket {SOC}: Failed to write register: {REG}", "SOC",
                       socNum, "REG", lg2::hex, sbrmiControlRegister);
        }
        return false;
    }

    // SB-TSI shares APML_ALERT_L with SB-RMI: a temperature alert latched
    // during boot holds the pin low and would hide the RAS alert edge.
    // SBTSIx02 is read-to-clear (as in clearSbrmiAlertMask()).
    uint8_t tsiStatus = 0;
    if ((read_sbtsi_status(socNum, &tsiStatus) == OOB_SUCCESS) &&
        (tsiStatus != 0))
    {
        lg2::info(
            "Socket {SOC}: Cleared latched SB-TSI alert. SBTSIx02 was {STS}",
            "SOC", socNum, "STS", lg2::hex, tsiStatus);
    }

    return true;
}

void Manager::unmaskSbrmiAlertEarly()
{
    // Boot-time errors can be signaled before PMFW is ready, and PMFW may
    // never become ready after such an error. The SBRMI alert mask must be
    // cleared by then, or APML_ALERT_L is not asserted and the error is not
    // seen. Only the mask bit is cleared, so an error that is already latched
    // asserts the alert once unmasked. One quick attempt per socket, retried
    // from a timer until every socket is unmasked or the host powers off;
    // never blocks the io loop.
    unmaskRetryTimer.cancel();
    const uint32_t generation = ++unmaskRetryGeneration;

    const bool logAttempt = (unmaskAttempts % platformInitLogInterval) == 0;
    bool allUnmasked = true;

    for (size_t i : socIndex)
    {
        if (!unmaskSbrmiAlert(static_cast<uint8_t>(i), logAttempt))
        {
            allUnmasked = false;
        }
    }

    if (allUnmasked)
    {
        lg2::info("SBRMI alert mask cleared early on all sockets ({COUNT} "
                  "retries)",
                  "COUNT", unmaskAttempts);
        unmaskAttempts = 0;
        return;
    }

    if (logAttempt)
    {
        lg2::info("SBRMI alert mask not cleared early (attempt {ATTEMPT}). "
                  "Retrying",
                  "ATTEMPT", unmaskAttempts + 1);
    }
    unmaskAttempts++;

    unmaskRetryTimer.expires_after(std::chrono::seconds(platformInitRetrySec));
    unmaskRetryTimer.async_wait(
        [this, generation](const boost::system::error_code& ec) {
            if (ec)
            {
                if (ec != boost::asio::error::operation_aborted)
                {
                    lg2::error("SBRMI unmask retry timer error: {MSG}", "MSG",
                               ec.message().c_str());
                }
                return;
            }
            if (generation != unmaskRetryGeneration)
            {
                // Replaced by a newer request or cancelled by the host
                // power-off after this wait had already completed
                return;
            }
            unmaskSbrmiAlertEarly();
        });
}

void Manager::requestGPIOEvents(
    const std::string& name, gpiod::line& gpioLine,
    boost::asio::posix::stream_descriptor& gpioEventDescriptor)
{
    try
    {
        // Find the GPIO line
        gpioLine = gpiod::find_line(name);
        if (!gpioLine)
        {
            throw std::runtime_error("Failed to find GPIO line: " + name);
        }

        // Request events for the GPIO line
        gpioLine.request({"RAS", gpiod::line_request::EVENT_BOTH_EDGES, 0});

        // Get the GPIO line file descriptor
        int gpioLineFd = gpioLine.event_get_fd();
        if (gpioLineFd < 0)
        {
            throw std::runtime_error(
                "Failed to get GPIO line file descriptor: " + name);
        }

        // Assign the file descriptor to gpioEventDescriptor
        gpioEventDescriptor.assign(gpioLineFd);
    }
    catch (const std::exception& e)
    {
        lg2::error("Exception: {ERROR}", "ERROR", e.what());
    }
}

void Manager::armAlertWait(
    boost::asio::posix::stream_descriptor& apmlAlertEvent,
    const gpiod::line& alertLine, size_t socket)
{
    apmlAlertEvent.async_wait(
        boost::asio::posix::stream_descriptor::wait_read,
        [this, alertLinePtr = &alertLine, socket,
         apmlAlertEventPtr = &apmlAlertEvent](
            const boost::system::error_code& ec) {
            if (ec)
            {
                if (ec == boost::asio::error::operation_aborted)
                {
                    lg2::debug("GPIO APML alert event canceled during shutdown");
                    return;
                }
                lg2::error("APML alert wait failed on socket {SOCKET}: {ERROR}. "
                           "Waiting again in 1 second",
                           "SOCKET", socket, "ERROR", ec.message().c_str());

                // No event to read: wait again later instead of calling
                // alertEventHandler(), whose event_read() would block.
                auto retryTimer = std::make_shared<boost::asio::steady_timer>(
                    io, std::chrono::seconds(1));
                retryTimer->async_wait(
                    [this, retryTimer, alertLinePtr, socket,
                     apmlAlertEventPtr](const boost::system::error_code& tec) {
                        if (tec)
                        {
                            return;
                        }
                        armAlertWait(*apmlAlertEventPtr, *alertLinePtr, socket);
                    });
                return;
            }
            alertEventHandler(*apmlAlertEventPtr, *alertLinePtr, socket);
        });
}

void Manager::alertEventHandler(
    boost::asio::posix::stream_descriptor& apmlAlertEvent,
    const gpiod::line& alertLine, size_t socket)
{
    // An exception here would end io.run() and the service with it, losing
    // the record being harvested. Log it and keep handling alerts.
    try
    {
        gpiod::line_event gpioLineEvent = alertLine.event_read();

        if (gpioLineEvent.event_type == gpiod::line_event::FALLING_EDGE)
        {
            lg2::debug("Falling Edge: APML Alert received");

            if (rcd == nullptr)
            {
                rcd = std::make_shared<FatalCperRecord>();
            }

            decodeInterrupt(socket);
        }
    }
    catch (const std::exception& e)
    {
        lg2::error("APML alert handling failed on socket {SOCKET}: {ERROR}",
                   "SOCKET", socket, "ERROR", e.what());
    }

    armAlertWait(apmlAlertEvent, alertLine, socket);
}

bool Manager::filterReportedMcaRecords(uint16_t sectionCount,
                                       uint16_t p0Count, uint8_t reqType)
{
    // Called with mcaErrorHarvestMtx held, after the bank images of all
    // sections have been read into mcaPtr->McaErrorInfo[].DumpData.
    //
    // A runtime MCA record returned by the polling-mode validity check stays
    // valid until PMFW clears the OOB MCA bank status. Reading it with
    // GET_BMC_RAS_RUNTIME_ERR_INFO does not clear it, so the same record is
    // returned on every poll. A record is identified by its socket and the
    // full bank image (STATUS, ADDR, MISC0 error count, IPID, SYND, DESTAT,
    // ...). A new hardware error changes the image (MISC0 error count or
    // STATUS overflow), so it is still reported.
    //
    // Interrupt-mode harvests are always reported: PMFW raised an alert for
    // them, which is a new event by definition.
    std::map<std::vector<uint32_t>, uint32_t> currentRecords;
    bool newRecordFound = false;

    for (uint16_t i = 0; i < sectionCount; i++)
    {
        size_t soc = (i < p0Count) ? socIndex[0] : socIndex[1];
        std::vector<uint32_t> record;
        bool readFailed = false;

        record.reserve(length32 + 1);
        record.push_back(static_cast<uint32_t>(soc));
        for (size_t d = 0; d < length32; d++)
        {
            uint32_t value = mcaPtr->McaErrorInfo[i].DumpData[d];
            if (value == badData)
            {
                readFailed = true;
            }
            record.push_back(value);
        }

        uint64_t status =
            (static_cast<uint64_t>(record[1 + mcaStatusHiIdx]) << 32) |
            record[1 + mcaStatusLoIdx];
        uint64_t ipid =
            (static_cast<uint64_t>(record[1 + mcaIpidHiIdx]) << 32) |
            record[1 + mcaIpidLoIdx];

        // A record with failed reads is not a reliable identity.
        if (readFailed)
        {
            newRecordFound = true;
            continue;
        }

        auto it = reportedMcaRecords.find(record);
        if (it == reportedMcaRecords.end())
        {
            newRecordFound = true;
            currentRecords.emplace(std::move(record), 0);
            lg2::debug("Socket {SOC}: new runtime MCA record ({MODE}), "
                       "IPID {IPID}, MCA_STATUS {STATUS}",
                       "SOC", soc, "MODE",
                       (reqType == pollingMode) ? "polling" : "interrupt",
                       "IPID", lg2::hex, ipid, "STATUS", lg2::hex, status);
        }
        else
        {
            currentRecords.emplace(std::move(record), it->second);
        }
    }

    if (reqType != pollingMode)
    {
        amd::ras::config::Manager::AttributeValue mcaPolling =
            configMgr.getAttribute("McaPollingEn");
        bool* mcaPollingEn = std::get_if<bool>(&mcaPolling);

        // Remember the records so the next poll does not report them again.
        // Only needed when polling is on; bounded in case PMFW never drops
        // them from the polling view.
        if ((mcaPollingEn != nullptr) && (*mcaPollingEn == true))
        {
            for (auto& [record, count] : currentRecords)
            {
                reportedMcaRecords.try_emplace(record, count);
            }
            if (reportedMcaRecords.size() > maxReportedMcaRecords)
            {
                reportedMcaRecords.clear();
            }
        }
        return true;
    }

    if (!newRecordFound)
    {
        for (auto& [record, count] : currentRecords)
        {
            count++;
            uint64_t status =
                (static_cast<uint64_t>(record[1 + mcaStatusHiIdx]) << 32) |
                record[1 + mcaStatusLoIdx];
            uint64_t ipid =
                (static_cast<uint64_t>(record[1 + mcaIpidHiIdx]) << 32) |
                record[1 + mcaIpidLoIdx];

            if (count == 1)
            {
                lg2::info(
                    "Socket {SOC}: runtime MCA record IPID {IPID}, "
                    "MCA_STATUS {STATUS} is still valid in firmware. "
                    "Already reported, no new CPER",
                    "SOC", record[0], "IPID", lg2::hex, ipid, "STATUS",
                    lg2::hex, status);
            }
            else
            {
                lg2::debug("Socket {SOC}: runtime MCA record IPID {IPID} "
                           "still valid, polls skipped {COUNT}",
                           "SOC", record[0], "IPID", lg2::hex, ipid, "COUNT",
                           count);
            }
        }
    }

    // The polling-mode result is the full set of records that are valid now.
    // Records that are gone are forgotten, so the same error is reported
    // again if it is logged again later.
    reportedMcaRecords = std::move(currentRecords);

    return newRecordFound;
}

void Manager::harvestRuntimeErrors(uint8_t errorPollingType,
                                   struct ras_rt_valid_err_inst p0Inst,
                                   struct ras_rt_valid_err_inst p1Inst,
                                   uint8_t reqType)
{
    uint32_t* severity = nullptr;
    uint64_t* checkInfo = nullptr;
    uint32_t highestSeverity;
    uint32_t sectionDesSize;
    uint32_t sectionSize;

    uint16_t sectionCount = p0Inst.number_of_inst + p1Inst.number_of_inst;

    // Default to non-fatal uncorrected so a section whose severity is not
    // classified is never treated as correctable.
    severity = new uint32_t[sectionCount];
    std::fill_n(severity, sectionCount,
                amd::ras::util::cper::sevNonFatalUncorrected);
    checkInfo = new uint64_t[sectionCount];

    if (errorPollingType == mcaErr)
    {
        std::unique_lock lock(mcaErrorHarvestMtx);

        mcaPtr->SectionDescriptor =
            new EFI_ERROR_SECTION_DESCRIPTOR[sectionCount];
        sectionDesSize = sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount;
        memset(mcaPtr->SectionDescriptor, 0, sectionDesSize);

        mcaPtr->McaErrorInfo = new RUNTIME_ERROR_INFO[sectionCount];
        sectionSize = sizeof(RUNTIME_ERROR_INFO) * sectionCount;
        memset(mcaPtr->McaErrorInfo, 0, sectionSize);

        uint16_t sectionStart = 0;

        if (p0Inst.number_of_inst != 0)
        {
            dumpProcErrorSection(mcaPtr, socIndex[0], p0Inst, mcaErr,
                                 sectionStart, severity, checkInfo);

            amd::ras::util::cper::dumpProcErrorInfoSection(
                mcaPtr, p0Inst.number_of_inst, checkInfo, sectionStart, 0,
                cpuId);
        }
        if (p1Inst.number_of_inst != 0)
        {
            sectionStart = sectionCount - p1Inst.number_of_inst;

            dumpProcErrorSection(mcaPtr, socIndex[1], p1Inst, mcaErr,
                                 sectionStart, severity, checkInfo);

            amd::ras::util::cper::dumpProcErrorInfoSection(
                mcaPtr, p1Inst.number_of_inst, checkInfo, sectionStart, 1,
                cpuId);
        }

        // PMFW keeps returning a record from the polling-mode validity check
        // for as long as the OOB MCA bank status stays valid. Report it once:
        // no CPER, PPR JSON or decode-service request for a replay.
        if (!filterReportedMcaRecords(sectionCount, p0Inst.number_of_inst,
                                      reqType))
        {
            delete[] mcaPtr->SectionDescriptor;
            mcaPtr->SectionDescriptor = nullptr;
            delete[] mcaPtr->McaErrorInfo;
            mcaPtr->McaErrorInfo = nullptr;
            delete[] checkInfo;
            delete[] severity;
            return;
        }

        amd::ras::util::cper::calculateSeverity(
            severity, sectionCount, &highestSeverity, runtimeMcaErr);

        amd::ras::util::cper::dumpHeader(mcaPtr, sectionCount, highestSeverity,
                                         runtimeMcaErr, boardId, recordId);

        amd::ras::util::cper::dumpErrorDescriptor(
            mcaPtr, sectionCount, runtimeMcaErr, severity, progId);

        // Generate RTPPR / BTPPR JSON files from the in-memory MCA register,
        // one file of each kind for the whole record
        std::vector<amd::ras::util::ppr::PprSectionRange> pprRanges;
        if (p0Inst.number_of_inst != 0)
        {
            pprRanges.push_back({0, p0Inst.number_of_inst,
                                 static_cast<uint8_t>(socIndex[0])});
        }
        if (p1Inst.number_of_inst != 0)
        {
            pprRanges.push_back(
                {static_cast<uint16_t>(sectionCount - p1Inst.number_of_inst),
                 p1Inst.number_of_inst, static_cast<uint8_t>(socIndex[1])});
        }
        amd::ras::util::ppr::generatePprJsonFiles(mcaPtr, pprRanges, errCount,
                                                  node, false);

        auto cperFilePath = amd::ras::util::cper::createFile(
            mcaPtr, runtimeMcaErr, sectionCount, errCount, node);

        // Only uncorrected (fatal / non-fatal) records are sent to
        // decode-service; corrected and informational records stay on the
        // BMC, so no Redfish event is generated for them.
        if (!cperFilePath.empty())
        {
            if (amd::ras::util::cper::isUncorrected(highestSeverity))
            {
                amd::ras::util::decode_service::submitCperForProcessing(
                    *conn, cperFilePath, static_cast<uint8_t>(socIndex[0]));
            }
            else
            {
                lg2::debug("Skipping decode-service submission for "
                           "corrected/informational CPER: {FILE}",
                           "FILE", cperFilePath);
            }
        }

        if (mcaPtr->SectionDescriptor != nullptr)
        {
            delete[] mcaPtr->SectionDescriptor;
            mcaPtr->SectionDescriptor = nullptr;
        }

        if (mcaPtr->McaErrorInfo != nullptr)
        {
            delete[] mcaPtr->McaErrorInfo;
            mcaPtr->McaErrorInfo = nullptr;
        }
    }
    else if (errorPollingType == dramCeccErr)
    {
        std::unique_lock lock(dramErrorHarvestMtx);

        dramPtr->SectionDescriptor =
            new EFI_ERROR_SECTION_DESCRIPTOR[sectionCount];
        sectionDesSize = sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount;
        memset(dramPtr->SectionDescriptor, 0, sectionDesSize);

        dramPtr->McaErrorInfo = new RUNTIME_ERROR_INFO[sectionCount];
        sectionSize = sizeof(RUNTIME_ERROR_INFO) * sectionCount;
        memset(dramPtr->McaErrorInfo, 0, sectionSize);

        uint16_t sectionStart = 0;

        if (p0Inst.number_of_inst != 0)
        {
            dumpProcErrorSection(dramPtr, 0, p0Inst, dramCeccErr, sectionStart,
                                 severity, checkInfo);
            amd::ras::util::cper::dumpProcErrorInfoSection(
                dramPtr, p0Inst.number_of_inst, checkInfo, sectionStart, 0,
                cpuId);
        }
        if (p1Inst.number_of_inst != 0)
        {
            sectionStart = sectionCount - p1Inst.number_of_inst;

            dumpProcErrorSection(dramPtr, 1, p1Inst, dramCeccErr, sectionStart,
                                 severity, checkInfo);
            amd::ras::util::cper::dumpProcErrorInfoSection(
                dramPtr, p1Inst.number_of_inst, checkInfo, sectionStart, 1,
                cpuId);
        }

        amd::ras::util::cper::calculateSeverity(
            severity, sectionCount, &highestSeverity, runtimeDramErr);

        amd::ras::util::cper::dumpHeader(dramPtr, sectionCount, highestSeverity,
                                         runtimeDramErr, boardId, recordId);

        amd::ras::util::cper::dumpErrorDescriptor(
            dramPtr, sectionCount, runtimeDramErr, severity, progId);

        // Generate RTPPR / BTPPR JSON files from the in-memory DRAM CECC,
        // one file of each kind for the whole record. Every counter instance
        // carries the same MCA data, so the instances map to one repair.
        std::vector<amd::ras::util::ppr::PprSectionRange> pprRanges;
        if (p0Inst.number_of_inst != 0)
        {
            pprRanges.push_back({0, p0Inst.number_of_inst,
                                 static_cast<uint8_t>(socIndex[0])});
        }
        if (p1Inst.number_of_inst != 0)
        {
            pprRanges.push_back(
                {static_cast<uint16_t>(sectionCount - p1Inst.number_of_inst),
                 p1Inst.number_of_inst, static_cast<uint8_t>(socIndex[1])});
        }
        amd::ras::util::ppr::generatePprJsonFiles(dramPtr, pprRanges, errCount,
                                                  node, true);

        auto cperFilePath = amd::ras::util::cper::createFile(
            dramPtr, runtimeDramErr, sectionCount, errCount, node);

        // Only uncorrected (fatal / non-fatal) records are sent to
        // decode-service; corrected and informational records stay on the
        // BMC, so no Redfish event is generated for them.
        if (!cperFilePath.empty())
        {
            if (amd::ras::util::cper::isUncorrected(highestSeverity))
            {
                amd::ras::util::decode_service::submitCperForProcessing(
                    *conn, cperFilePath, static_cast<uint8_t>(socIndex[0]));
            }
            else
            {
                lg2::debug("Skipping decode-service submission for "
                           "corrected/informational CPER: {FILE}",
                           "FILE", cperFilePath);
            }
        }

        if (dramPtr->SectionDescriptor != nullptr)
        {
            delete[] dramPtr->SectionDescriptor;
            dramPtr->SectionDescriptor = nullptr;
        }

        if (dramPtr->McaErrorInfo != nullptr)
        {
            delete[] dramPtr->McaErrorInfo;
            dramPtr->McaErrorInfo = nullptr;
        }
    }
    else if (errorPollingType == pcieErr)
    {
        std::unique_lock lock(pcieErrorHarvestMtx);

        pciePtr->SectionDescriptor =
            new EFI_ERROR_SECTION_DESCRIPTOR[sectionCount];
        sectionDesSize = sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount;
        memset(pciePtr->SectionDescriptor, 0, sectionDesSize);

        pciePtr->PcieErrorData = new EFI_AMD_PCIE_ERROR_DATA[sectionCount];
        sectionSize = sizeof(EFI_AMD_PCIE_ERROR_DATA) * sectionCount;
        memset(pciePtr->PcieErrorData, 0, sectionSize);

        uint16_t sectionStart = 0;

        if (p0Inst.number_of_inst != 0)
        {
            dumpProcErrorSection(pciePtr, socIndex[0], p0Inst, pcieErr,
                                 sectionStart, severity, checkInfo);
        }
        if (p1Inst.number_of_inst != 0)
        {
            sectionStart = sectionCount - p1Inst.number_of_inst;

            dumpProcErrorSection(pciePtr, socIndex[1], p1Inst, pcieErr,
                                 sectionStart, severity, checkInfo);
        }

        amd::ras::util::cper::calculateSeverity(
            severity, sectionCount, &highestSeverity, runtimePcieErr);

        amd::ras::util::cper::dumpHeader(pciePtr, sectionCount, highestSeverity,
                                         runtimePcieErr, boardId, recordId);

        amd::ras::util::cper::dumpErrorDescriptor(
            pciePtr, sectionCount, runtimePcieErr, severity, progId);

        auto cperFilePath = amd::ras::util::cper::createFile(
            pciePtr, runtimePcieErr, sectionCount, errCount, node);

        // Only uncorrected (fatal / non-fatal) records are sent to
        // decode-service; corrected and informational records stay on the
        // BMC, so no Redfish event is generated for them.
        if (!cperFilePath.empty())
        {
            if (amd::ras::util::cper::isUncorrected(highestSeverity))
            {
                amd::ras::util::decode_service::submitCperForProcessing(
                    *conn, cperFilePath, static_cast<uint8_t>(socIndex[0]));
            }
            else
            {
                lg2::debug("Skipping decode-service submission for "
                           "corrected/informational CPER: {FILE}",
                           "FILE", cperFilePath);
            }
        }

        if (pciePtr->SectionDescriptor != nullptr)
        {
            delete[] pciePtr->SectionDescriptor;
            pciePtr->SectionDescriptor = nullptr;
        }

        if (pciePtr->PcieErrorData != nullptr)
        {
            delete[] pciePtr->PcieErrorData;
            pciePtr->PcieErrorData = nullptr;
        }
    }

    if (checkInfo != nullptr)
    {
        delete[] checkInfo;
        checkInfo = nullptr;
    }

    if (severity != nullptr)
    {
        delete[] severity;
        severity = nullptr;
    }
}

oob_status_t Manager::runTimeErrValidityCheck(
    uint8_t socNum, struct ras_rt_err_req_type rt_err_category,
    struct ras_rt_valid_err_inst* inst)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    if (apmlInitialized == true)
    {
        ret =
            get_bmc_ras_run_time_err_validity_ck(socNum, rt_err_category, inst);
        if (ret)
        {
            lg2::debug("Failed to get bmc ras runtime error validity check");
        }
    }

    return ret;
}

void Manager::runTimeErrorInfoCheck(uint8_t errType, uint8_t reqType)
{
    struct ras_rt_valid_err_inst p0_inst, p1_inst;
    struct ras_rt_err_req_type rt_err_category;

    oob_status_t p0_ret = OOB_MAILBOX_CMD_UNKNOWN;
    oob_status_t p1_ret = OOB_MAILBOX_CMD_UNKNOWN;

    rt_err_category.err_type = errType;
    rt_err_category.req_type = reqType;

    memset(&p0_inst, 0, sizeof(p0_inst));
    memset(&p1_inst, 0, sizeof(p1_inst));

    p0_ret = runTimeErrValidityCheck(socIndex[0], rt_err_category, &p0_inst);

    if (cpuCount == 2)
    {
        p1_ret =
            runTimeErrValidityCheck(socIndex[1], rt_err_category, &p1_inst);
    }

    if ((errType == mcaErr) && (reqType == pollingMode) &&
        (p0_ret == OOB_SUCCESS) && (p0_inst.number_of_inst == 0) &&
        ((cpuCount != 2) ||
         ((p1_ret == OOB_SUCCESS) && (p1_inst.number_of_inst == 0))))
    {
        // No runtime MCA record is valid any more. A record seen again
        // later is a new error and must be reported.
        std::unique_lock lock(mcaErrorHarvestMtx);
        reportedMcaRecords.clear();
    }

    if (((p0_ret == OOB_SUCCESS) && (p0_inst.number_of_inst > 0)) ||
        ((p1_ret == OOB_SUCCESS) && (p1_inst.number_of_inst > 0)))
    {
        if (errType == mcaErr)
        {
            if (mcaPtr == nullptr)
            {
                mcaPtr = std::make_shared<McaRuntimeCperRecord>();
            }
            harvestRuntimeErrors(errType, p0_inst, p1_inst, reqType);
        }
        else if (errType == dramCeccErr)
        {
            if (reqType == pollingMode)
            {
                if (p0_inst.number_of_inst != 0)
                {
                    harvestDramCeccErrorCounters(p0_inst, 0);
                }
                if (p1_inst.number_of_inst != 0)
                {
                    harvestDramCeccErrorCounters(p1_inst, 1);
                }
            }
            else if (reqType == interruptMode)
            {
                if (dramPtr == nullptr)
                {
                    dramPtr = std::make_shared<McaRuntimeCperRecord>();
                }
                harvestRuntimeErrors(errType, p0_inst, p1_inst, reqType);
            }
        }
        else if (errType == pcieErr)
        {
            if (pciePtr == nullptr)
            {
                pciePtr = std::make_shared<PcieRuntimeCperRecord>();
            }
            harvestRuntimeErrors(errType, p0_inst, p1_inst, reqType);
        }
    }
}

void Manager::getLastTransAddr(const std::shared_ptr<FatalCperRecord>& fatalPtr,
                               uint8_t socNum)
{
    oob_status_t ret;
    uint8_t blkId = 0;
    uint16_t n = 0;
    uint16_t maxOffset32;
    uint32_t data;
    struct ras_df_err_chk err_chk;
    union ras_df_err_dump df_err = {0};

    ret = read_ras_df_err_validity_check(socNum, blkId, &err_chk);

    if (ret)
    {
        lg2::error("Failed to read RAS DF validity check");
    }
    else
    {
        if (err_chk.df_block_instances != 0)
        {
            maxOffset32 = ((err_chk.err_log_len % 4) ? 1 : 0) +
                          (err_chk.err_log_len >> 2);
            while (n < err_chk.df_block_instances)
            {
                for (uint32_t offset = 0; offset < maxOffset32; offset++)
                {
                    memset(&data, 0, sizeof(data));
                    /* Offset */
                    df_err.input[0] = offset * 4;
                    /* DF block ID */
                    df_err.input[1] = blkId;
                    /* DF block ID instance */
                    df_err.input[2] = n;

                    ret = read_ras_df_err_dump(socNum, df_err, &data);

                    fatalPtr->ErrorRecord[socNum]
                        .DfDumpData.LastTransAddr[n]
                        .WdtData[offset] = data;
                }
                n++;
            }
        }
    }
}

void Manager::harvestDebugLogDump(
    const std::shared_ptr<FatalCperRecord>& fatalPtr, uint8_t socNum,
    uint8_t blkId, int64_t* apmlRetryCount, uint16_t& debugLogIdOffset)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    uint16_t retries = 0;
    uint16_t n = 0;
    uint16_t maxOffset32;
    uint32_t data;
    struct ras_df_err_chk err_chk;
    union ras_df_err_dump df_err = {0};

    while (ret != OOB_SUCCESS)
    {
        retries++;

        ret = read_ras_df_err_validity_check(socNum, blkId, &err_chk);

        if (ret == OOB_SUCCESS)
        {
            lg2::info("Socket: {SOCKET},Debug Log ID : {ID} read successful,"
                      "Block instance : {INST} , Err log length : {LEN}",
                      "SOCKET", socNum, "ID", blkId, "INST",
                      static_cast<unsigned short>(err_chk.df_block_instances),
                      "LEN", static_cast<unsigned short>(err_chk.err_log_len));
            break;
        }

        if (retries > *apmlRetryCount)
        {
            lg2::error("Socket: {SOCKET},Debug Log ID : {DBG_ID} read failed",
                       "SOCKET", socNum, "DBG_ID", blkId);

            /*If 5Bh command fails ,0xBAADDA7A is written thrice in the PCIE
             * dump region*/
            fatalPtr->ErrorRecord[socNum].DebugLogIdData[debugLogIdOffset++] =
                blkId;
            fatalPtr->ErrorRecord[socNum].DebugLogIdData[debugLogIdOffset++] =
                badData;
            fatalPtr->ErrorRecord[socNum].DebugLogIdData[debugLogIdOffset++] =
                badData;
            fatalPtr->ErrorRecord[socNum].DebugLogIdData[debugLogIdOffset++] =
                badData;

            break;
        }
    }
    if (ret == OOB_SUCCESS)
    {
        if (err_chk.df_block_instances != 0)
        {
            uint32_t debugLogIdHeader =
                (static_cast<uint32_t>(err_chk.err_log_len) << 16) |
                (static_cast<uint32_t>(err_chk.df_block_instances) << 8) |
                static_cast<uint32_t>(blkId);

            fatalPtr->ErrorRecord[socNum].DebugLogIdData[debugLogIdOffset++] =
                debugLogIdHeader;

            maxOffset32 = ((err_chk.err_log_len % 4) ? 1 : 0) +
                          (err_chk.err_log_len >> 2);

            while (n < err_chk.df_block_instances)
            {
                bool apmlHang = false;

                for (uint32_t offset = 0; offset < maxOffset32; offset++)
                {
                    if (apmlHang == false)
                    {
                        memset(&data, 0, sizeof(data));
                        memset(&df_err, 0, sizeof(df_err));

                        /* Offset */
                        df_err.input[0] = offset * 4;
                        /* DF block ID */
                        df_err.input[1] = blkId;
                        /* DF block ID instance */
                        df_err.input[2] = n;

                        ret = read_ras_df_err_dump(socNum, df_err, &data);

                        if (ret != OOB_SUCCESS)
                        {
                            // retry
                            uint16_t retryCount = *apmlRetryCount;

                            while (retryCount > 0)
                            {
                                memset(&data, 0, sizeof(data));
                                memset(&df_err, 0, sizeof(df_err));

                                /* Offset */
                                df_err.input[0] = offset * 4;
                                /* DF block ID */
                                df_err.input[1] = blkId;
                                /* DF block ID instance */
                                df_err.input[2] = n;

                                ret =
                                    read_ras_df_err_dump(socNum, df_err, &data);

                                if (ret == OOB_SUCCESS)
                                {
                                    break;
                                }
                                retryCount--;
                                sleep(1);
                            }

                            if (ret != OOB_SUCCESS)
                            {
                                lg2::error("Failed to read debug log dump for "
                                           "debug log ID : {BLK_ID}",
                                           "BLK_ID", blkId);
                                data = badData;
                                /*the Dump APML command fails in the middle of
                                  the iterative loop, then write BAADDA7A for
                                  the remaining iterations in the for loop*/
                                apmlHang = true;
                            }
                        }
                    }

                    fatalPtr->ErrorRecord[socNum]
                        .DebugLogIdData[debugLogIdOffset++] = data;
                }
                n++;
            }
        }
    }
}

void Manager::harvestBreakEvent(uint8_t socNum)
{
    constexpr uint16_t sectionCount = 2; // Standard section count is 2
    uint32_t errorSeverity = 1;          // Error severity for fatal error is 1
    uint8_t baseReg = 0x80;
    int regCount = 8;
    uint8_t buff;
    oob_status_t ret;

    if (rcd->SectionDescriptor == nullptr)
    {
        rcd->SectionDescriptor = new EFI_ERROR_SECTION_DESCRIPTOR[sectionCount];
        std::memset(rcd->SectionDescriptor, 0,
                    sectionCount * sizeof(EFI_ERROR_SECTION_DESCRIPTOR));
    }

    if (rcd->ErrorRecord == nullptr)
    {
        rcd->ErrorRecord = new EFI_AMD_FATAL_ERROR_DATA[sectionCount];
        std::memset(rcd->ErrorRecord, 0,
                    sectionCount * sizeof(EFI_AMD_FATAL_ERROR_DATA));
    }

    amd::ras::util::cper::dumpHeader(rcd, sectionCount, errorSeverity, fatalErr,
                                     boardId, recordId);
    amd::ras::util::cper::dumpErrorDescriptor(rcd, sectionCount, fatalErr,
                                              &errorSeverity, progId);
    amd::ras::util::cper::dumpProcessorError(rcd, socNum, cpuId, socIndex,
                                             breakEventBanks);
    amd::ras::util::cper::dumpContext(rcd, breakEventBanks, 0, socNum, ppin,
                                      uCode, breakEvent);
    memcpy(rcd->SectionDescriptor[socNum].FruString, &socNum, sizeof(socNum));

    // Drop any stale boot status from a previous event on this socket
    breakEventStatus.erase(socNum);
    BreakEventStatus status;

    for (int offset : std::views::iota(0, regCount))
    {
        ret = readOobRegister(socNum, baseReg + offset, &buff);
        if (ret != OOB_SUCCESS)
        {
            lg2::error("Socket {SOC}: Failed to read register: {REGISTER}\n",
                       "SOC", socNum, "REGISTER", lg2::hex, baseReg + offset);
            rcd->ErrorRecord[socNum].CrashDumpData[0].McaData[offset] = badData;
            continue;
        }
        rcd->ErrorRecord[socNum].CrashDumpData[0].McaData[offset] = buff;

        lg2::debug("Register {REG}: Read Value: {VAL}\n", "REG", lg2::hex,
                   baseReg + offset, "VAL", lg2::hex, buff);

        if (offset == mp0OutBndMsg0Offset)
        {
            status.msg0 = buff;
        }
        else if (offset == mp0OutBndMsg1Offset)
        {
            status.msg1 = buff;
        }
    }

    // Kept so the recovery action can decode the ASP boot status without
    // reading the registers again
    breakEventStatus[socNum] = status;

    constexpr uint8_t crashDataSize = 32;
    rcd->ErrorRecord[socNum].RegisterArraySize = crashDataSize;
}

void Manager::harvestMcaDataBanks(uint8_t socNum,
                                  struct ras_df_err_chk errorCheck)
{
    uint16_t n = 0;
    uint16_t maxOffset32;
    uint32_t buffer;
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    bool validSignatureId = false;

    uint32_t syndOffsetLo = 0;
    uint32_t syndOffsetHi = 0;
    uint32_t ipidOffsetLo = 0;
    uint32_t ipidOffsetHi = 0;
    uint32_t statusOffsetLo = 0;
    uint32_t statusOffsetHi = 0;

    uint32_t mcaStatusLo = 0;
    uint32_t mcaStatusHi = 0;
    uint32_t mcaIpidLo = 0;
    uint32_t mcaIpidHi = 0;
    uint32_t mcaSyndLo = 0;
    uint32_t mcaSyndHi = 0;
    uint32_t mcaPspSynd1Lo = 0;
    uint32_t mcaPspSynd1Hi = 0;
    uint32_t mcaPspSynd2Lo = 0;
    uint32_t mcaPspSynd2Hi = 0;

    amd::ras::config::Manager::AttributeValue sigIdOffsetVal =
        configMgr.getAttribute("SigIdOffset");
    std::vector<std::string>* sigIDOffset =
        std::get_if<std::vector<std::string>>(&sigIdOffsetVal);

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* apmlRetryCount = std::get_if<int64_t>(&apmlRetry);

    uint16_t sectionCount = 2;  // Standard section count is 2
    uint32_t errorSeverity = 1; // Error severity for fatal error is 1

    if (rcd->SectionDescriptor == nullptr)
    {
        rcd->SectionDescriptor = new EFI_ERROR_SECTION_DESCRIPTOR[sectionCount];
        std::memset(rcd->SectionDescriptor, 0,
                    2 * sizeof(EFI_ERROR_SECTION_DESCRIPTOR));
    }

    if (rcd->ErrorRecord == nullptr)
    {
        rcd->ErrorRecord = new EFI_AMD_FATAL_ERROR_DATA[sectionCount];
        std::memset(rcd->ErrorRecord, 0, 2 * sizeof(EFI_AMD_FATAL_ERROR_DATA));
    }

    amd::ras::util::cper::dumpHeader(rcd, sectionCount, errorSeverity, fatalErr,
                                     boardId, recordId);
    amd::ras::util::cper::dumpErrorDescriptor(rcd, sectionCount, fatalErr,
                                              &errorSeverity, progId);
    amd::ras::util::cper::dumpProcessorError(rcd, socNum, cpuId, socIndex,
                                             errorCheck.df_block_instances);
    amd::ras::util::cper::dumpContext(rcd, errorCheck.df_block_instances,
                                      errorCheck.err_log_len, socNum, ppin,
                                      uCode, contextType);

    uint8_t blkId;

    getLastTransAddr(rcd, socNum);

    uint16_t debugLogIdOffset = 0;
    union ras_df_err_dump dfError = {0};

    for (blkId = 0; blkId < blockId.size(); blkId++)
    {
        harvestDebugLogDump(rcd, socNum, blockId[blkId], apmlRetryCount,
                            debugLogIdOffset);
    }

    syndOffsetLo = std::stoul((*sigIDOffset)[0], nullptr, base16);
    syndOffsetHi = std::stoul((*sigIDOffset)[1], nullptr, base16);
    ipidOffsetLo = std::stoul((*sigIDOffset)[2], nullptr, base16);
    ipidOffsetHi = std::stoul((*sigIDOffset)[3], nullptr, base16);
    statusOffsetLo = std::stoul((*sigIDOffset)[4], nullptr, base16);
    statusOffsetHi = std::stoul((*sigIDOffset)[5], nullptr, base16);

    maxOffset32 = ((errorCheck.err_log_len % 4) ? 1 : 0) +
                  (errorCheck.err_log_len >> 2);

    uint16_t blockInstances = errorCheck.df_block_instances;

    if ((blockInstances > maxMcaBanks) || (maxOffset32 > maxMcaWords))
    {
        lg2::error("Socket {SOCKET}: MCA bank count {NUMBANKS} or length "
                   "{MAX_OFFSET} words out of range. Not harvesting MCA banks",
                   "SOCKET", socNum, "NUMBANKS", blockInstances, "MAX_OFFSET",
                   maxOffset32);
        blockInstances = 0;
        maxOffset32 = 0;
    }

    lg2::info("Number of Valid MCA bank: {NUMBANKS}", "NUMBANKS",
              blockInstances);
    lg2::info("Number of 32 Bit Words:{MAX_OFFSET}", "MAX_OFFSET", maxOffset32);

    // Set once a word has used all its retries: the mailbox is not answering,
    // so the rest of the record is marked invalid without more reads.
    bool mailboxFailed = false;

    while (n < blockInstances)
    {
        for (uint32_t offset = 0; offset < maxOffset32; offset++)
        {
            if (mailboxFailed == true)
            {
                rcd->ErrorRecord[socNum].CrashDumpData[n].McaData[offset] =
                    badData;
                continue;
            }

            memset(&buffer, 0, sizeof(buffer));
            memset(&dfError, 0, sizeof(dfError));
            /* Offset */
            dfError.input[0] = offset * 4;
            /* DF block ID */
            dfError.input[1] = mcaDebugLogId;
            /* DF block ID instance */
            dfError.input[2] = n;

            ret = read_ras_df_err_dump(socNum, dfError, &buffer);

            if (ret != OOB_SUCCESS)
            {
                // Retry budget is per 32-bit word, and the first word that
                // uses it up ends the reads for this record. Decrementing the
                // shared config value left later words with no retry at all.
                int64_t retriesLeft = *apmlRetryCount;

                while (retriesLeft > 0)
                {
                    memset(&buffer, 0, sizeof(buffer));
                    memset(&dfError, 0, sizeof(dfError));
                    /* Offset */
                    dfError.input[0] = offset * 4;
                    /* DF block ID */
                    dfError.input[1] = mcaDebugLogId;
                    /* DF block ID instance */
                    dfError.input[2] = n;

                    ret = read_ras_df_err_dump(socNum, dfError, &buffer);

                    if (ret == OOB_SUCCESS)
                    {
                        break;
                    }
                    retriesLeft--;
                    sleep(1);
                }
                if (ret != OOB_SUCCESS)
                {
                    lg2::error("Socket {SOCKET} : Failed to get MCA bank data "
                               "from Bank:{N}, Offset:{OFFSET}, Err:{ERR}",
                               "SOCKET", socNum, "N", n, "OFFSET", lg2::hex,
                               offset, "ERR", ret);
                    lg2::error("Socket {SOCKET} : Marking the remaining MCA "
                               "bank data invalid",
                               "SOCKET", socNum);
                    rcd->ErrorRecord[socNum].CrashDumpData[n].McaData[offset] =
                        badData; // Write BAADDA7A pattern on error
                    mailboxFailed = true;
                    continue;
                }

            } // if (ret != OOB_SUCCESS)

            rcd->ErrorRecord[socNum].CrashDumpData[n].McaData[offset] = buffer;

            if (dfError.input[0] == statusOffsetLo)
            {
                mcaStatusLo = buffer;
            }
            if (dfError.input[0] == statusOffsetHi)
            {
                mcaStatusHi = buffer;

                /*Bit 23 and bit 25 of MCA_STATUS_HI
                  should be set for a valid signature ID*/
                if ((mcaStatusHi & (1 << 25)) && (mcaStatusHi & (1 << 23)))
                {
                    validSignatureId = true;
                }
            }
            if (dfError.input[0] == ipidOffsetLo)
            {
                mcaIpidLo = buffer;
            }
            if (dfError.input[0] == ipidOffsetHi)
            {
                mcaIpidHi = buffer;
            }
            if (dfError.input[0] == syndOffsetLo)
            {
                mcaSyndLo = buffer;
            }
            if (dfError.input[0] == syndOffsetHi)
            {
                mcaSyndHi = buffer;
            }
            if (dfError.input[0] == mcaPspSynd1LoCode)
            {
                mcaPspSynd1Lo = buffer;
            }
            if (dfError.input[0] == mcaPspSynd1HiCode)
            {
                mcaPspSynd1Hi = buffer;
            }
            if (dfError.input[0] == mcaPspSynd2LoCode)
            {
                mcaPspSynd2Lo = buffer;
            }
            if (dfError.input[0] == mcaPspSynd2HiCode)
            {
                mcaPspSynd2Hi = buffer;
            }

        } // for loop

        if (validSignatureId == true)
        {
            rcd->ErrorRecord[socNum].SignatureID[0] = mcaSyndLo;
            rcd->ErrorRecord[socNum].SignatureID[1] = mcaSyndHi;
            rcd->ErrorRecord[socNum].SignatureID[2] = mcaIpidLo;
            rcd->ErrorRecord[socNum].SignatureID[3] = mcaIpidHi;
            rcd->ErrorRecord[socNum].SignatureID[4] = mcaStatusLo;
            rcd->ErrorRecord[socNum].SignatureID[5] = mcaStatusHi;

            rcd->ErrorRecord[socNum].ProcError.ValidFields =
                rcd->ErrorRecord[socNum].ProcError.ValidFields | 0x4;

            validSignatureId = false;
        }
        else
        {
            mcaSyndLo = 0;
            mcaSyndHi = 0;
            mcaIpidLo = 0;
            mcaIpidHi = 0;
            mcaStatusLo = 0;
            mcaStatusHi = 0;
        }

        memcpy(rcd->SectionDescriptor[socNum].FruString + offLo1,
               &mcaPspSynd1Lo, copySize);
        memcpy(rcd->SectionDescriptor[socNum].FruString + offHi1,
               &mcaPspSynd1Hi, copySize);
        memcpy(rcd->SectionDescriptor[socNum].FruString + offLo2,
               &mcaPspSynd2Lo, copySize);
        memcpy(rcd->SectionDescriptor[socNum].FruString + offHi2,
               &mcaPspSynd2Hi, copySize);

        n++;
    }
}

bool Manager::harvestMcaValidityCheck(uint8_t info,
                                      struct ras_df_err_chk* errorCheck)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* apmlRetryCount = std::get_if<int64_t>(&apmlRetry);
    int64_t attempts = (apmlRetryCount != nullptr) ? *apmlRetryCount + 1 : 1;

    for (int64_t retries = 1; retries <= attempts; retries++)
    {
        // read_ras_df_err_validity_check() only writes errorCheck on
        // success. Clear it so a failed read never leaves a stale or
        // uninitialised bank count behind.
        *errorCheck = {};

        ret = read_ras_df_err_validity_check(info, mcaDebugLogId, errorCheck);

        if ((ret == OOB_SUCCESS) && (errorCheck->df_block_instances != 0) &&
            (errorCheck->df_block_instances <= maxMcaBanks))
        {
            return true;
        }

        lg2::error("Socket {SOCKET}: Invalid MCA bank validity status. "
                   "Retry Count: {RETRY_COUNT}, Err: {ERR}, Banks: {NUMBANKS}",
                   "SOCKET", info, "RETRY_COUNT", retries, "ERR", ret,
                   "NUMBANKS",
                   static_cast<uint16_t>(errorCheck->df_block_instances));
        sleep(1);
    }

    lg2::error("Socket {SOCK}: Failed to get MCA debug log ID with valid status",
               "SOCK", info);

    *errorCheck = {};

    return false;
}

bool Manager::checkIfCPUAlertsProcessed()
{
    size_t alertProcessedCount = 0;

    for (size_t i = 0; i < cpuCount; i++)
    {
        if (cpuAlertProcessed[i] == true)
        {
            alertProcessedCount++;
        }
    }

    if (alertProcessedCount == cpuCount)
    {
        return true;
    }

    return false;
}

bool Manager::decodeInterrupt(uint8_t socNum)
{
    std::unique_lock lock(harvestMutex);
    struct ras_df_err_chk errorCheck = {};
    uint8_t buf;
    bool resetHangError = false;
    bool resetReady = false;
    bool runtimeError = false;
    bool nonMcaShutdownError = false;
    cpuAlertProcessed.resize(cpuCount, false);

    if (cfErrorReceived)
    {
        // The alert keeps firing while the error is latched: log it once
        if (cfLatchLogged == false)
        {
            lg2::info(
                "Control fabric error latched, ignoring alert for SOC {SOC}",
                "SOC", socNum);
            cfLatchLogged = true;
        }
        return true;
    }

    if (read_sbrmi_status(socNum, &buf) == OOB_SUCCESS)
    {
        lg2::debug("Socket {SOC}: Read status register. Value: 0x{BUF}", "SOC",
                   socNum, "BUF", lg2::hex, buf);

        // Clear SBRMIx02 bit 3 (SwAsyncAlertSts) to re-arm GPIO alert
        if (buf & 0x08)
        {
            oob_status_t ret =
                esmi_oob_write_byte(socNum, sbrmiStatusRegister, SBRMI, 0x08);
            if (ret != OOB_SUCCESS)
            {
                lg2::error("Socket {SOC}: Failed to clear SBRMIx02 bit 3",
                           "SOC", socNum);
            }
        }

        /*Check if Alert Status bit is set and clear AlertSts*/
        if (buf & 0x1)
        {
            lg2::info("Socket {SOC}: APML_ALERT_L asserted due to MCE error",
                      "SOC", socNum);

            uint8_t buffer;
            oob_status_t ret;

            for (size_t i = 0; i < sizeof(alert_status); i++)
            {
                ret =
                    esmi_oob_read_byte(socNum, alert_status[i], SBRMI, &buffer);

                if (ret == OOB_SUCCESS)
                {
                    if ((buffer & byteMask) != 0)
                    {
                        lg2::info(
                            "Socket {SOC} : MCE Stat of SBRMIx[0x{REG}] is set to 0x{DATA}",
                            "SOC", socNum, "REG", lg2::hex, alert_status[i],
                            "DATA", lg2::hex, buffer);

                        buffer = buffer & byteMask;

                        ret = esmi_oob_write_byte(socNum, alert_status[i],
                                                  SBRMI, buffer);

                        if (ret != OOB_SUCCESS)
                        {
                            lg2::error("Failed to write register: {REG}", "REG",
                                       lg2::hex, alert_status[i]);
                        }
                    }
                }
                else
                {
                    lg2::info("Socket {SOC}: Failed to read SBRMIx[0x{REG}] ",
                              "SOC", socNum, "REG", lg2::hex, alert_status[i]);
                }
            }
        }
    }

    // Check if APML ALERT is because of RAS
    if (read_sbrmi_ras_status(socNum, &buf) == OOB_SUCCESS)
    {
        lg2::debug("Read RAS status register. Value: {BUF}", "BUF", lg2::hex,
                   buf);
        // check RAS Status Register
        if (buf & 0xFF)
        {
            lg2::error("The alert signaled is due to a RAS fatal error");

            if (buf & cfError)
            {
                // A pending 6Ah retry must not change the reset delay of the
                // syncflood in progress (AIFS may have stopped its counter)
                fatalDelayRetryTimer.cancel();

                if (buf & sysMgmtCtrlErr)
                {
                    /*if RasStatus[reset_ctrl_err] is set in any of the
                      processors, proceed to cold reset, regardless of the
                      status of the other P
                    */

                    lg2::info(
                        "Socket {SOC}: Control fabric error, BMC may reset",
                        "SOC", socNum);

                    deactivateRuntimeErrorPolling();
                    cfErrorReceived = true;

                    harvestBreakEvent(socNum);
                    cpuAlertProcessed.assign(cpuCount, true);
                }
                else if (buf & resetHangErr)
                {
                    // As integ_sp8 (handleFchError): report the hang on
                    // Redfish and leave the reset to the operator. Also
                    // harvest and submit the Break Event CPER, as for a
                    // control fabric error, so the hang has a record; the
                    // recovery action stays skipped, whatever
                    // SystemRecoveryMode is.
                    const std::string rasErrMsg =
                        "System hang while resetting in syncflood. "
                        "Suggested next step is to do an additional manual "
                        "immediate reset";
                    lg2::error("Socket {SOC}: {MSG}", "SOC", socNum, "MSG",
                               rasErrMsg);
                    amd::ras::util::postRedfishEvent(
                        "OpenBMC.0.1.CPUError", rasErrMsg,
                        "xyz.openbmc_project.Logging.Entry.Level.Critical");

                    harvestBreakEvent(socNum);
                    cpuAlertProcessed.assign(cpuCount, true);
                    resetHangError = true;
                }
            }
            else
            {
                if (buf & fatalError)
                {
                    // A pending 6Ah retry must not change the reset delay of
                    // the syncflood in progress
                    fatalDelayRetryTimer.cancel();

                    if (buf & shutdownError)
                    {
                        lg2::info(
                            "Socket {SOC}: MCA CPU shutdown error detected. "
                            "System may reset after harvesting MCA data.",
                            "SOC", socNum);

                        contextType = shutdown;
                    }
                    else
                    {
                        lg2::info(
                            "Socket {SOC}: RAS FATAL error detected. "
                            "System may reset after harvesting MCA data.",
                            "SOC", socNum);

                        contextType = crashdump;
                    }

                    if (false == harvestMcaValidityCheck(socNum, &errorCheck))
                    {
                        // Never harvest with a bank count the processor did
                        // not report: a failed 5Bh leaves errorCheck
                        // untouched, so clear it and build a 0-bank record.
                        errorCheck = {};
                        lg2::error(
                            "Socket {SOC}: No valid MCA bank reported over APML. Harvesting additional debug log ID dumps only",
                            "SOC", socNum);
                    }
                    harvestMcaDataBanks(socNum, errorCheck);
                }
                else if (buf & shutdownError)
                {
                    lg2::info(
                        "Socket {SOC}: Non-MCA shutdown error detected",
                        "SOC", socNum);

                    nonMcaShutdownError = true;
                }
                else
                {
                    if (buf & mcaErrOverflow)
                    {
                        runTimeErrorInfoCheck(mcaErr, interruptMode);

                        lg2::info(
                            "Socket {SOC}: MCA runtime error counter overflow",
                            "SOC", socNum);

                        runtimeError = true;
                    }
                    if (buf & dramCeccErrOverflow)
                    {
                        runTimeErrorInfoCheck(dramCeccErr, interruptMode);

                        lg2::info(
                            "Socket {SOC}: DRAM CECC runtime error counter overflow",
                            "SOC", socNum);

                        runtimeError = true;
                    }
                    if (buf & pcieErrOverflow)
                    {
                        runTimeErrorInfoCheck(pcieErr, interruptMode);

                        lg2::info(
                            "Socket {SOC}: PCIe runtime error counter overflow",
                            "SOC", socNum);

                        runtimeError = true;
                    }
                }
            }

            cpuAlertProcessed[socNum] = true;

            // Clear RAS status register
            // 0x4c is a SB-RMI register acting as write to clear
            // check PPR to determine whether potential bug in PPR or in
            // implementation of SMU?
            writeOobRegister(socNum, 0x4C, buf);

            if (runtimeError == true || nonMcaShutdownError == true)
            {
                return true;
            }

            if (checkIfCPUAlertsProcessed() == true)
            {
                resetReady = true;
            }
            if (resetReady == true)
            {
                auto cperFilePath = amd::ras::util::cper::createFile(
                    rcd, fatalErr, 2, errCount, node);

                if (!cperFilePath.empty())
                {
                    amd::ras::util::decode_service::submitCperForProcessing(
                        *conn, cperFilePath, socNum);
                }

                // A reset hang is recorded, not recovered: the BMC never
                // resets for it (as before), the operator does.
                bool recoveryAction = (resetHangError == false);

                amd::ras::config::Manager::AttributeValue aifsArmed =
                    configMgr.getAttribute("AifsArmed");
                bool* aifsArmedFlag = std::get_if<bool>(&aifsArmed);

                amd::ras::config::Manager::AttributeValue configSigId =
                    configMgr.getAttribute("AifsSignatureIdList");
                std::map<std::string, std::string>* configSigIdList =
                    std::get_if<std::map<std::string, std::string>>(
                        &configSigId);

                if ((*aifsArmedFlag == true) &&
                    (amd::ras::util::cper::checkSignatureIdMatch(
                         configSigIdList, rcd) == true))
                {
                    lg2::info("AIFS armed for the system");

                    std::ifstream inputFile(
                        "/home/root/bmcweb_persistent_data.json");

                    /*Check if there is any active subscriptions for
                      the local AIFS flow*/
                    if (inputFile.is_open())
                    {
                        nlohmann::json jsonData;
                        inputFile >> jsonData;

                        if (jsonData.find("subscriptions") != jsonData.end())
                        {
                            lg2::info("Subscriptions found");
                            const auto& subscriptionsArray =
                                jsonData["subscriptions"];
                            if (subscriptionsArray.is_array())
                            {
                                for (const auto& subscription :
                                     subscriptionsArray)
                                {
                                    const auto& messageIds =
                                        subscription["MessageIds"];
                                    if (messageIds.is_array())
                                    {
                                        bool messageIdFound = std::any_of(
                                            messageIds.begin(),
                                            messageIds.end(),
                                            [](const std::string& messageId) {
                                                return messageId ==
                                                       "AmdAifsFailureMatch";
                                            });
                                        if (messageIdFound)
                                        {
                                            recoveryAction = false;

                                            struct ras_override_delay dataIn = {
                                                0, 0, 0};
                                            bool ackResp;
                                            dataIn.stop_delay_counter = 1;
                                            oob_status_t ret;

                                            amd::ras::config::Manager::AttributeValue
                                                disableResetCounter =
                                                    configMgr.getAttribute(
                                                        "DisableAifsResetOnSyncfloodCounter");
                                            bool* disableResetCntr =
                                                std::get_if<bool>(
                                                    &disableResetCounter);

                                            if (*disableResetCntr == true)
                                            {
                                                lg2::info(
                                                    "Disable Aifs Delay Reset on Syncflood counter is true. Sending Delay Reset on Syncflood override APML command");
                                                ret =
                                                    override_delay_reset_on_sync_flood(
                                                        socNum, dataIn,
                                                        &ackResp);

                                                if (ret)
                                                {
                                                    lg2::error(
                                                        "Failed to override delay value reset on syncflood Err:{ERRNO}",
                                                        "ERRNO", ret);
                                                }
                                                else
                                                {
                                                    lg2::info(
                                                        "Successfully sent Reset delay on Syncflood command");
                                                }
                                            }

                                            amd::ras::util::postRedfishEvent(
                                                "OpenBMC.0.1.AmdAifsFailureMatch", "",
                                                "xyz.openbmc_project.Logging.Entry.Level.Informational");

                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        inputFile.close();
                    }
                }
                if (recoveryAction == true)
                {
                    executeRecoveryAction(buf, socNum);
                }

                if (rcd->SectionDescriptor != nullptr)
                {
                    delete[] rcd->SectionDescriptor;
                    rcd->SectionDescriptor = nullptr;
                }
                if (rcd->ErrorRecord != nullptr)
                {
                    delete[] rcd->ErrorRecord;
                    rcd->ErrorRecord = nullptr;
                }

                rcd = nullptr;

                cpuAlertProcessed.assign(cpuCount, false);
            }
        }
    }
    else
    {
        lg2::debug("Nothing to Harvest. Not RAS Error");
    }
    return true;
}

oob_status_t Manager::setRasOobConfig(struct oob_config_d_in oob_config)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    for (size_t i = 0; i < cpuCount; i++)
    {
        amd::ras::config::Manager::AttributeValue apmlRetry =
            configMgr.getAttribute("ApmlRetries");
        int64_t* retryCount = std::get_if<int64_t>(&apmlRetry);
        int64_t retryLimit = *retryCount;

        while (retryLimit > 0)
        {
            --retryLimit;
            ret = set_bmc_ras_oob_config(socIndex[i], oob_config);

            if (ret == OOB_SUCCESS || ret == OOB_MAILBOX_CMD_UNKNOWN)
            {
                break;
            }
            sleep(1);
        }

        if (ret == OOB_SUCCESS)
        {
            lg2::info(
                "BMC RAS oob configuration set successfully for the processor "
                "P{PROCESSOR}",
                "PROCESSOR", i);
        }
        else
        {
            lg2::error(
                "Failed to set BMC RAS OOB configuration for the processor "
                "P{PROCESSOR}",
                "PROCESSOR", i);
            break;
        }
    }

    return ret;
}

oob_status_t Manager::getOobRegisters(struct oob_config_d_in* oob_config)
{
    oob_status_t ret;
    uint32_t dataOut = 0;

    ret = get_bmc_ras_oob_config(0, &dataOut);

    if (ret)
    {
        sd_journal_print(LOG_INFO, "Failed to get ras oob configuration \n");
    }
    else
    {
        oob_config->core_mca_err_reporting_en =
            (dataOut >> MCA_ERR_REPORT_EN & 1);
        oob_config->dram_cecc_oob_ec_mode =
            (dataOut >> DRAM_CECC_OOB_EC_MODE & TRIBBLE_BITS);
        oob_config->dram_cecc_leak_rate =
            (dataOut >> DRAM_CECC_LEAK_RATE) & 0x1F;
        oob_config->pcie_err_reporting_en = (dataOut >> PCIE_ERR_REPORT_EN & 1);
        oob_config->mca_oob_misc0_ec_enable = (dataOut & 1);
    }
    return ret;
}

oob_status_t Manager::setMcaErrThreshold()
{
    oob_status_t ret = OOB_NOT_SUPPORTED;
    struct run_time_threshold th;

    memset(&th, 0, sizeof(th));

    amd::ras::config::Manager::AttributeValue mcaThreshold =
        configMgr.getAttribute("McaThresholdEn");

    bool* mcaThresholdEn = std::get_if<bool>(&mcaThreshold);

    if (*mcaThresholdEn == true)
    {
        th.err_type = 0; /*00 = MCA error type*/

        amd::ras::config::Manager::AttributeValue mcaErrThresholdCount =
            configMgr.getAttribute("McaErrThresholdCnt");

        int64_t* mcaErrThresholdCnt =
            std::get_if<int64_t>(&mcaErrThresholdCount);

        th.err_count_th = *mcaErrThresholdCnt;
        th.max_intrupt_rate = 1;

        struct oob_config_d_in oob_config;

        memset(&oob_config, 0, sizeof(oob_config));

        ret = getOobRegisters(&oob_config);

        /* Core MCA Error Reporting Enable */
        oob_config.core_mca_err_reporting_en = 1;
        oob_config.mca_oob_misc0_ec_enable = 1;

        // Never write back fields that could not be read
        if (ret == OOB_SUCCESS)
        {
            ret = setRasOobConfig(oob_config);
        }

        if (ret == OOB_SUCCESS)
        {
            lg2::info("Setting MCA error threshold");
            ret = setRasErrThreshold(th);
        }
    }

    amd::ras::config::Manager::AttributeValue mcaUmcThreshold =
        configMgr.getAttribute("McaThresholdEn");
    bool* mcaUmcThresholdEn = std::get_if<bool>(&mcaUmcThreshold);

    if (*mcaUmcThresholdEn == true)
    {
        int64_t* mcaUmcErrThresholdCnt = nullptr;
        amd::ras::config::Manager::AttributeValue mcaUmcErrThresholdCount;

        /* A config persisted by an older build has no McaUmcErrThresholdCnt;
         * keep the MCA threshold alone in that case. */
        try
        {
            mcaUmcErrThresholdCount =
                configMgr.getAttribute("McaUmcErrThresholdCnt");
            mcaUmcErrThresholdCnt =
                std::get_if<int64_t>(&mcaUmcErrThresholdCount);
        }
        catch (std::exception& e)
        {
            lg2::info("McaUmcErrThresholdCnt not in the RAS config, MCA UMC "
                      "error threshold not set");
        }

        if (mcaUmcErrThresholdCnt != nullptr)
        {
            th.err_type = 3; /*0b11 = MCA UMC error type*/
            th.err_count_th = *mcaUmcErrThresholdCnt;
            th.max_intrupt_rate = 1;

            struct oob_config_d_in oob_config;

            memset(&oob_config, 0, sizeof(oob_config));

            ret = getOobRegisters(&oob_config);

            /* Core MCA Error Reporting Enable */
            oob_config.core_mca_err_reporting_en = 1;
            oob_config.mca_oob_misc0_ec_enable = 1;

            // Never write back fields that could not be read
            if (ret == OOB_SUCCESS)
            {
                ret = setRasOobConfig(oob_config);
            }

            if (ret == OOB_SUCCESS)
            {
                lg2::info("Setting MCA UMC error threshold");
                ret = setRasErrThreshold(th);
            }
        }
    }

    amd::ras::config::Manager::AttributeValue dramCeccThreshold =
        configMgr.getAttribute("DramCeccThresholdEn");
    bool* dramCeccThresholdEn = std::get_if<bool>(&dramCeccThreshold);

    if (*dramCeccThresholdEn == true)
    {
        th.err_type = 1; /*01 = DRAM CECC error type*/

        amd::ras::config::Manager::AttributeValue dramCeccErrThresholdCount =
            configMgr.getAttribute("DramCeccErrThresholdCnt");
        int64_t* dramCeccThresholdCnt =
            std::get_if<int64_t>(&dramCeccErrThresholdCount);

        th.err_count_th = *dramCeccThresholdCnt;
        th.max_intrupt_rate = 1;

        struct oob_config_d_in oob_config;

        memset(&oob_config, 0, sizeof(oob_config));

        ret = getOobRegisters(&oob_config);

        amd::ras::config::Manager::AttributeValue dramCeccOobEcModeVal =
            configMgr.getAttribute("DramCeccOobEcMode");
        int64_t* dramCeccOobEcMode =
            std::get_if<int64_t>(&dramCeccOobEcModeVal);

        amd::ras::config::Manager::AttributeValue dramCeccLeakRateVal =
            configMgr.getAttribute("DramCeccLeakRate");
        int64_t* dramCeccLeakRate =
            std::get_if<int64_t>(&dramCeccLeakRateVal);

        oob_config.dram_cecc_oob_ec_mode =
            static_cast<uint8_t>(*dramCeccOobEcMode);
        oob_config.dram_cecc_leak_rate =
            static_cast<uint8_t>(*dramCeccLeakRate);
        oob_config.mca_oob_misc0_ec_enable = 1;

        // Never write back fields that could not be read
        if (ret == OOB_SUCCESS)
        {
            ret = setRasOobConfig(oob_config);
        }

        if (ret == OOB_SUCCESS)
        {
            lg2::info("Setting Dram Cecc Error threshold");
            ret = setRasErrThreshold(th);
        }
    }
    return ret;
}

void Manager::runTimeErrorPolling()
{
    oob_status_t ret;

    lg2::info("Setting MCA and DRAM OOB Config");

    ret = setMcaOobConfig();

    /*setMcaOobConfig is not supported for Genoa platform.
      Enable run time error polling only if SetMcaOobConfig command
      is supported for the platform*/
    if (ret != OOB_MAILBOX_CMD_UNKNOWN)
    {
        lg2::info("Setting PCIE OOB Config");

        setPcieOobConfig();

        lg2::info(
            "Starting seprate threads to perform runtime error polling as "
            "per user settings");

        amd::ras::config::Manager::AttributeValue mcaPolling =
            configMgr.getAttribute("McaPollingPeriod");
        int64_t* mcaPollingPeriod = std::get_if<int64_t>(&mcaPolling);

        amd::ras::config::Manager::AttributeValue dramCeccPolling =
            configMgr.getAttribute("DramCeccPollingPeriod");
        int64_t* dramCeccPollingPeriod = std::get_if<int64_t>(&dramCeccPolling);

        amd::ras::config::Manager::AttributeValue pcieAerPolling =
            configMgr.getAttribute("PcieAerPollingPeriod");
        int64_t* pcieAerPollingPeriod = std::get_if<int64_t>(&pcieAerPolling);

        mcaErrorPollingHandler(mcaPollingPeriod);

        dramCeccErrorPollingHandler(dramCeccPollingPeriod);

        pcieAerErrorPollingHandler(pcieAerPollingPeriod);
    }
    else
    {
        lg2::error("Runtime error polling is not supported for this platform");
        return;
    }

    ret = setMcaErrThreshold();

    if (ret == OOB_MAILBOX_CMD_UNKNOWN)
    {
        lg2::error(
            "Runtime error threshold is not supported for this platform");
    }
    else
    {
        setPcieErrThreshold();
    }
}

oob_status_t Manager::getRasOobConfig(struct oob_config_d_in* oob_config)
{
    oob_status_t ret;
    uint32_t dataOut = 0;

    ret = get_bmc_ras_oob_config(0, &dataOut);

    if (ret)
    {
        sd_journal_print(LOG_INFO, "Failed to get ras oob configuration \n");
    }
    else
    {
        oob_config->core_mca_err_reporting_en =
            (dataOut >> MCA_ERR_REPORT_EN & 1);
        oob_config->dram_cecc_oob_ec_mode =
            (dataOut >> DRAM_CECC_OOB_EC_MODE & TRIBBLE_BITS);
        oob_config->dram_cecc_leak_rate =
            (dataOut >> DRAM_CECC_LEAK_RATE) & 0x1F;
        oob_config->pcie_err_reporting_en = (dataOut >> PCIE_ERR_REPORT_EN & 1);
        oob_config->mca_oob_misc0_ec_enable = (dataOut & 1);
    }
    return ret;
}

oob_status_t Manager::setMcaOobConfig()
{
    oob_status_t ret;
    struct oob_config_d_in oob_config;

    memset(&oob_config, 0, sizeof(oob_config));

    amd::ras::config::Manager::AttributeValue mcaPolling =
        configMgr.getAttribute("McaPollingEn");
    bool* mcaPollingEn = std::get_if<bool>(&mcaPolling);

    amd::ras::config::Manager::AttributeValue dramCeccPolling =
        configMgr.getAttribute("DramCeccPollingEn");
    bool* dramCeccPollingEn = std::get_if<bool>(&dramCeccPolling);

    if (*mcaPollingEn == true)
    {
        /* Core MCA OOB Error Reporting Enable */
        oob_config.core_mca_err_reporting_en = 1;
    }

    if (*dramCeccPollingEn == true)
    {
        /* DRAM CECC OOB Error Counter Mode */
        amd::ras::config::Manager::AttributeValue dramCeccOobEcModeVal =
            configMgr.getAttribute("DramCeccOobEcMode");
        int64_t* dramCeccOobEcMode =
            std::get_if<int64_t>(&dramCeccOobEcModeVal);

        amd::ras::config::Manager::AttributeValue dramCeccLeakRateVal =
            configMgr.getAttribute("DramCeccLeakRate");
        int64_t* dramCeccLeakRate =
            std::get_if<int64_t>(&dramCeccLeakRateVal);

        oob_config.core_mca_err_reporting_en = 1;
        oob_config.dram_cecc_oob_ec_mode =
            static_cast<uint8_t>(*dramCeccOobEcMode);
        oob_config.dram_cecc_leak_rate =
            static_cast<uint8_t>(*dramCeccLeakRate);
    }
    else
    {
        amd::ras::config::Manager::AttributeValue dramCeccOobEcModeVal =
            configMgr.getAttribute("DramCeccOobEcMode");
        int64_t* dramCeccOobEcMode =
            std::get_if<int64_t>(&dramCeccOobEcModeVal);

        amd::ras::config::Manager::AttributeValue dramCeccLeakRateVal =
            configMgr.getAttribute("DramCeccLeakRate");
        int64_t* dramCeccLeakRate =
            std::get_if<int64_t>(&dramCeccLeakRateVal);

        oob_config.dram_cecc_oob_ec_mode =
            static_cast<uint8_t>(*dramCeccOobEcMode);
        oob_config.dram_cecc_leak_rate =
            static_cast<uint8_t>(*dramCeccLeakRate);
        oob_config.mca_oob_misc0_ec_enable = 1;
    }

    ret = setRasOobConfig(oob_config);

    return ret;
}

oob_status_t Manager::setPcieOobRegisters()
{
    oob_status_t ret;
    struct oob_config_d_in oob_config;

    memset(&oob_config, 0, sizeof(oob_config));
    ret = getRasOobConfig(&oob_config);

    // Never write back fields that could not be read: the DRAM CECC mode,
    // leak rate and MISC0 enable would be written as 0
    if (ret != OOB_SUCCESS)
    {
        return ret;
    }

    oob_config.pcie_err_reporting_en = 1;
    oob_config.core_mca_err_reporting_en = 1;

    ret = setRasOobConfig(oob_config);
    return ret;
}

oob_status_t Manager::setPcieOobConfig()
{
    return setPcieOobRegisters();
}

oob_status_t Manager::setRasErrThreshold(struct run_time_threshold th)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    for (size_t i = 0; i < cpuCount; i++)
    {
        amd::ras::config::Manager::AttributeValue apmlRetry =
            configMgr.getAttribute("ApmlRetries");
        int64_t* retryCount = std::get_if<int64_t>(&apmlRetry);
        int64_t retryLimit = *retryCount;

        while (retryLimit > 0)
        {
            --retryLimit;
            ret = set_bmc_ras_err_threshold(socIndex[i], th);

            if (ret != OOB_SUCCESS)
            {
                lg2::error("Failed to set error threshold for processor P0");
            }
            else
            {
                break;
            }

            sleep(1);
        }
    }
    return ret;
}

static const char* fatalDelayStateName(int state)
{
    static constexpr std::array<const char*, 5> names = {
        "notSent", "retrying", "set", "refused", "failed"};
    return (state >= 0 && state < static_cast<int>(names.size()))
               ? names[state]
               : "unknown";
}

void Manager::resetFatalHarvestDelay()
{
    fatalDelayRetryTimer.cancel();
    fatalDelayRetryCount = 0;
    fatalDelayState = FatalDelayState::notSent;

    std::error_code ec;
    std::filesystem::remove(fatalDelayStateFile, ec);
}

void Manager::setFatalHarvestDelayOnServiceStart()
{
    // The service (re)started while the host is up. If this boot already has
    // an outcome (recorded by an earlier instance of the service), keep it:
    // sending again would use another of the 5 requests the CPU allows.
    std::ifstream in(fatalDelayStateFile);
    int state = -1;
    if (in >> state)
    {
        if (state == static_cast<int>(FatalDelayState::set) ||
            state == static_cast<int>(FatalDelayState::refused) ||
            state == static_cast<int>(FatalDelayState::failed))
        {
            fatalDelayState = static_cast<FatalDelayState>(state);
            lg2::info("Fatal harvest delay override already handled in this "
                      "host boot ({STATE}), not sent again",
                      "STATE", fatalDelayStateName(state));
            return;
        }
    }

    lg2::info("Setting fatal harvest delay override");
    setFatalHarvestDelay();
}

void Manager::setFatalHarvestDelay(bool isRetry)
{
    if (!isRetry && (fatalDelayState != FatalDelayState::notSent))
    {
        // Already sent in this host boot (or a retry is pending)
        return;
    }

    amd::ras::config::Manager::AttributeValue fatalDelayEnVal =
        configMgr.getAttribute("FatalHarvestDelayEn");
    bool* fatalHarvestDelayEn = std::get_if<bool>(&fatalDelayEnVal);

    if (fatalHarvestDelayEn == nullptr || *fatalHarvestDelayEn == false)
    {
        return;
    }

    amd::ras::config::Manager::AttributeValue fatalDelayMinsVal =
        configMgr.getAttribute("FatalHarvestDelayMins");
    int64_t* fatalHarvestDelayMins = std::get_if<int64_t>(&fatalDelayMinsVal);

    if (fatalHarvestDelayMins == nullptr)
    {
        return;
    }

    struct ras_override_delay delayDataIn = {0, 0, 0};
    bool ackResp = false;

    // PMFW refuses (and does not count) a delay below 5 minutes
    int64_t mins = *fatalHarvestDelayMins;
    if (mins >= 5 && mins <= 120)
    {
        delayDataIn.delay_val_override = static_cast<uint8_t>(mins);
    }
    else
    {
        delayDataIn.delay_val_override = 5; // minimum safe fallback
    }
    const auto delayMins =
        static_cast<uint32_t>(delayDataIn.delay_val_override);

    // Only socket 0 (the master) is valid for this request
    oob_status_t ret = override_delay_reset_on_sync_flood(
        socIndex[0], delayDataIn, &ackResp);

    if ((ret == OOB_SUCCESS) && ackResp)
    {
        lg2::info("Fatal harvest delay override set to {MINS} mins. "
                  "CPU will wait before resetting after syncflood. Attempt: "
                  "{ATTEMPT}",
                  "MINS", delayMins, "ATTEMPT", fatalDelayRetryCount + 1);
        fatalDelayState = FatalDelayState::set;
    }
    else if ((ret == OOB_SUCCESS) || (ret == OOB_MAILBOX_CMD_ABORTED) ||
             (ret == OOB_MAILBOX_INVALID_INPUT_ARGS) ||
             (ret == OOB_MAILBOX_CMD_UNKNOWN))
    {
        // DataOut 0 or mailbox status 0x1: the CPU refused the request (5 per
        // boot already used, delay below 5 minutes, or a fatal error is being
        // handled). The answer stays the same until the host resets, so it is
        // not retried.
        lg2::error("Fatal harvest delay override ({MINS} mins) refused by the "
                   "CPU: {ERR}. The CPU resets with the BIOS delay after a "
                   "syncflood",
                   "MINS", delayMins, "ERR", ret);
        fatalDelayState = FatalDelayState::refused;
    }
    else if (fatalDelayRetryCount < fatalDelayRetryMax)
    {
        // Transport error (timeout, not ready): the request may not have
        // reached the CPU. Retry later from the io loop.
        fatalDelayRetryCount++;
        lg2::error("Failed to send fatal harvest delay override ({MINS} mins): "
                   "{ERR}. Retry {ATTEMPT} of {MAX} in {SEC} s",
                   "MINS", delayMins, "ERR", ret, "ATTEMPT",
                   fatalDelayRetryCount, "MAX", fatalDelayRetryMax, "SEC",
                   fatalDelayRetrySecs);
        fatalDelayState = FatalDelayState::retrying;
        fatalDelayRetryTimer.expires_after(
            std::chrono::seconds(fatalDelayRetrySecs));
        fatalDelayRetryTimer.async_wait(
            [this](const boost::system::error_code& ec) {
                if (ec)
                {
                    return;
                }
                if ((apmlInitialized == false) || cfErrorReceived)
                {
                    return;
                }
                setFatalHarvestDelay(true);
            });
        return;
    }
    else
    {
        lg2::error("Fatal harvest delay override not sent after {ATTEMPT} "
                   "attempts: {ERR}. The CPU resets with the BIOS delay after "
                   "a syncflood",
                   "ATTEMPT", fatalDelayRetryCount + 1, "ERR", ret);
        fatalDelayState = FatalDelayState::failed;
    }

    fatalDelayRetryTimer.cancel();
    fatalDelayRetryCount = 0;

    // Record the outcome for this boot so a restart of the service does not
    // send again
    std::error_code ec;
    std::filesystem::create_directories(
        std::filesystem::path(fatalDelayStateFile).parent_path(), ec);
    std::ofstream out(fatalDelayStateFile, std::ios::trunc);
    out << static_cast<int>(fatalDelayState) << '\n';
}

oob_status_t Manager::setPcieErrThreshold()
{
    oob_status_t ret = OOB_NOT_SUPPORTED;
    struct run_time_threshold th;

    memset(&th, 0, sizeof(th));

    amd::ras::config::Manager::AttributeValue pcieAerThreshold =
        configMgr.getAttribute("PcieAerThresholdEn");
    bool* pcieAerThresholdEn = std::get_if<bool>(&pcieAerThreshold);

    if (*pcieAerThresholdEn)
    {
        setPcieOobRegisters();

        th.err_type = 2; /*00 = PCIE error type*/

        amd::ras::config::Manager::AttributeValue pcieAerErrThresholdCount =
            configMgr.getAttribute("PcieAerErrThresholdCnt");
        int64_t* pcieAerErrThresholdCnt =
            std::get_if<int64_t>(&pcieAerErrThresholdCount);

        th.err_count_th = *pcieAerErrThresholdCnt;
        th.max_intrupt_rate = 1;

        lg2::info("Setting PCIE error threshold");

        ret = setRasErrThreshold(th);
    }
    return ret;
}

template <typename PtrType>
void Manager::dumpProcErrorSection(
    const std::shared_ptr<PtrType>& data, uint8_t socNum,
    struct ras_rt_valid_err_inst inst, uint8_t category, uint16_t section,
    uint32_t* Severity, uint64_t* CheckInfo)
{
    uint16_t n = 0;
    struct run_time_err_d_in dataIn;
    uint32_t dataOut = 0;
    uint64_t mcaStatusRegister = 0;
    uint32_t oobAerHeader = 0;
    uint32_t offset, baseOffset;
    oob_status_t ret;

    uint32_t mcaPspSynd1Lo = 0;
    uint32_t mcaPspSynd1Hi = 0;
    uint32_t mcaPspSynd2Lo = 0;
    uint32_t mcaPspSynd2Hi = 0;

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* apmlRetryCount = std::get_if<int64_t>(&apmlRetry);

    lg2::info("Harvesting errors for category {CATEGORY}", "CATEGORY",
              category);

    std::shared_ptr<McaRuntimeCperRecord> ProcPtr;
    std::shared_ptr<PcieRuntimeCperRecord> PciePtr;

    if constexpr (std::is_same_v<PtrType, McaRuntimeCperRecord>)
    {
        ProcPtr = std::static_pointer_cast<McaRuntimeCperRecord>(data);
    }
    else if constexpr (std::is_same_v<PtrType, PcieRuntimeCperRecord>)
    {
        PciePtr = std::static_pointer_cast<PcieRuntimeCperRecord>(data);
    }
    else
    {
        return;
    }

    while (n < inst.number_of_inst)
    {
        if (category ==
            1) // For Dram Cecc error , the dump started from offset 4
        {
            baseOffset = 4;
        }
        else
        {
            baseOffset = 0;
        }

        uint32_t dumpIndex = 0;
        // Never write past DumpData[] / PcieData[] of this section
        const uint32_t dumpCapacity = ProcPtr ? length32 : length91;

        for (offset = baseOffset;
             (offset < inst.number_bytes) && (offset <= maxRtErrOffset);
             offset = offset + 4)
        {
            if (dumpIndex >= dumpCapacity)
            {
                break;
            }

            memset(&dataIn, 0, sizeof(dataIn));
            memset(&dataOut, 0, sizeof(dataOut));
            dataIn.offset = offset;
            dataIn.category = category;
            dataIn.valid_inst_index = n;

            ret = get_bmc_ras_run_time_error_info(socNum, dataIn, &dataOut);

            if (ret != OOB_SUCCESS)
            {
                // retry
                while (*apmlRetryCount > 0)
                {
                    memset(&dataIn, 0, sizeof(dataIn));
                    memset(&dataOut, 0, sizeof(dataOut));
                    dataIn.offset = offset;
                    dataIn.category = category;
                    dataIn.valid_inst_index = n;

                    ret = get_bmc_ras_run_time_error_info(socNum, dataIn,
                                                          &dataOut);

                    if (ret == OOB_SUCCESS)
                    {
                        break;
                    }
                    (*apmlRetryCount)--;
                    sleep(1);
                }
            }
            if (ret != OOB_SUCCESS)
            {
                lg2::error(
                    "Socket {SOCKET} : Failed to get runtime error info for instance.",
                    "SOCKET", socNum);
                if (ProcPtr)
                {
                    ProcPtr->McaErrorInfo[section].DumpData[dumpIndex] =
                        badData;
                }
                else if (PciePtr)
                {
                    PciePtr->PcieErrorData[section].PcieData[dumpIndex] =
                        badData;
                }
                dumpIndex++;
                continue;
            }
            if (ProcPtr)
            {
                ProcPtr->McaErrorInfo[section].DumpData[dumpIndex] = dataOut;

                if (dataIn.offset == 8)
                {
                    mcaStatusRegister = mcaStatusRegister | ((uint64_t)dataOut);
                }
                else if (dataIn.offset == 12)
                {
                    mcaStatusRegister = ((uint64_t)dataOut << 32) |
                                        mcaStatusRegister;
                }

                if (dataIn.offset == mcaPspSynd1LoCode + baseOffset)
                {
                    mcaPspSynd1Lo = dataOut;
                }
                else if (dataIn.offset == mcaPspSynd1HiCode + baseOffset)
                {
                    mcaPspSynd1Hi = dataOut;
                }
                else if (dataIn.offset == mcaPspSynd2LoCode + baseOffset)
                {
                    mcaPspSynd2Lo = dataOut;
                }
                else if (dataIn.offset == mcaPspSynd2HiCode + baseOffset)
                {
                    mcaPspSynd2Hi = dataOut;
                }
            }
            else if (PciePtr)
            {
                if (dumpIndex == index28)
                {
                    PciePtr->PcieErrorData[section].PcieData[dumpIndex] =
                        oobAerHeader;
                    dumpIndex++;
                }

                if (dataIn.offset == 0)
                {
                    oobAerHeader = dataOut;
                    continue;
                }
                else
                {
                    PciePtr->PcieErrorData[section].PcieData[dumpIndex] =
                        dataOut;
                }
            }
            dumpIndex++;

        } // for loop

        if ((category == 0) || (category == 1))
        {
            memcpy(ProcPtr->SectionDescriptor[section].FruString + offLo1,
                   &mcaPspSynd1Lo, copySize);
            memcpy(ProcPtr->SectionDescriptor[section].FruString + offHi1,
                   &mcaPspSynd1Hi, copySize);
            memcpy(ProcPtr->SectionDescriptor[section].FruString + offLo2,
                   &mcaPspSynd2Lo, copySize);
            memcpy(ProcPtr->SectionDescriptor[section].FruString + offHi2,
                   &mcaPspSynd2Hi, copySize);

            CheckInfo[section] = 0;
            CheckInfo[section] |= ((mcaStatusRegister >> 57) & 1ULL) << 19;
            CheckInfo[section] |= ((mcaStatusRegister >> 61) & 1ULL) << 20;
            CheckInfo[section] |= ((mcaStatusRegister >> 62) & 1ULL) << 23;
            CheckInfo[section] |= (5ULL << 16);
            // MS Check ValidFields[15:0]: ErrorType, ProcessorContextCorrupt,
            // Uncorrected and Overflow carry valid information
            CheckInfo[section] |= msCheckValidBits;

            if (((mcaStatusRegister & (1ULL << 61)) == 0) &&
                ((mcaStatusRegister & (1ULL << 44)) == 0))
            {
                Severity[section] = 2; // Non fatal corrected
            }
            else if ((((mcaStatusRegister & (1ULL << 61)) == 0) &&
                      ((mcaStatusRegister & (1ULL << 44)) != 0)) ||
                     (((mcaStatusRegister & (1ULL << 61)) != 0) &&
                      ((mcaStatusRegister & (1ULL << 57)) == 0)))
            {
                Severity[section] = 0; // Non datal uncorrected
            }
        }
        else if (category == 2) // PCIE error
        {
            // Classify from the AER registers of the record. The firmware
            // severity in the OOB AER header follows Root Error Status, which
            // does not record an ERR_FATAL/ERR_NONFATAL that DPC contained.
            uint32_t aer[amd::ras::util::cper::aerDwords];
            std::memcpy(aer,
                        reinterpret_cast<const uint8_t*>(
                            PciePtr->PcieErrorData + section) +
                            (pcieAerIndex * sizeof(uint32_t)),
                        sizeof(aer));
            Severity[section] =
                amd::ras::util::cper::pcieErrorSeverity(aer, oobAerHeader);
        }
        n++;
        section++;
    }
}

void Manager::harvestDramCeccErrorCounters(struct ras_rt_valid_err_inst inst,
                                           uint8_t socNum)
{
    uint32_t dataOut = 0;
    struct run_time_err_d_in dataIn;
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* retryCount = std::get_if<int64_t>(&apmlRetry);

    if (inst.number_of_inst != 0)
    {
        uint16_t n = 0;
        while (n < inst.number_of_inst)
        {
            memset(&dataIn, 0, sizeof(dataIn));
            memset(&dataOut, 0, sizeof(dataOut));
            dataIn.valid_inst_index = n;
            dataIn.offset = 0;
            dataIn.category = dramCeccErr;

            ret = get_bmc_ras_run_time_error_info(socNum, dataIn, &dataOut);

            if (ret != OOB_SUCCESS)
            {
                // retry
                while (*retryCount > 0)
                {
                    memset(&dataIn, 0, sizeof(dataIn));
                    memset(&dataOut, 0, sizeof(dataOut));
                    dataIn.offset = 0;
                    dataIn.category = dramCeccErr;
                    dataIn.valid_inst_index = n;

                    ret = get_bmc_ras_run_time_error_info(socNum, dataIn,
                                                          &dataOut);
                    if (ret == OOB_SUCCESS)
                    {
                        break;
                    }
                    (*retryCount)--;
                    sleep(1);
                }
            }
            n++;
        }

        if (ret == OOB_SUCCESS)
        {
            uint16_t dimmErrCount;
            uint8_t ch_num;
            uint8_t chip_sel_num;

            dimmErrCount = dataOut & 0xFFFF;

            ch_num = (dataOut >> 16) & 0x1F;

            lg2::info("Channel from the APML {CHN}", "CHN", ch_num);

            std::map<int, char> dimmPairSequence = {
                {0, 'H'},  {1, 'H'},  {2, 'D'},  {3, 'D'},  {4, 'F'},
                {5, 'F'},  {6, 'B'},  {7, 'B'},  {8, 'G'},  {9, 'G'},
                {10, 'C'}, {11, 'C'}, {12, 'E'}, {13, 'E'}, {14, 'A'},
                {15, 'A'}, {16, 'P'}, {17, 'P'}, {18, 'L'}, {19, 'L'},
                {20, 'N'}, {21, 'N'}, {22, 'J'}, {23, 'J'}, {24, 'O'},
                {25, 'O'}, {26, 'K'}, {27, 'K'}, {28, 'M'}, {29, 'M'},
                {30, 'I'}, {31, 'I'}};

            char channel = '\0';

            auto it = dimmPairSequence.find(ch_num);

            if (it != dimmPairSequence.end())
            {
                channel = it->second;
            }

            std::string socNumStr = std::to_string(socNum);
            std::string rootErrStatus = "P" + socNumStr + "_CHANNEL_" + channel;

            chip_sel_num = (dataOut >> chipSelNumPos) & 3;

            uint8_t DimmNumber = chip_sel_num >> 1;

            if (DimmNumber)
            {
                rootErrStatus = rootErrStatus + std::to_string(DimmNumber);
            }
            lg2::info("Channel = {DIMM}", "DIMM", rootErrStatus);
            lg2::info("Error count = {COUNT}", "COUNT", dimmErrCount);

            std::string objectPath =
                "/xyz/openbmc_project/inventory/Memory/" + rootErrStatus;

            sdbusplus::bus_t bus = sdbusplus::bus::new_default();
            uint16_t correctableErrorCount =
                amd::ras::util::getProperty<uint16_t>(
                    bus, "xyz.openbmc_project.PCIe", objectPath.c_str(),
                    "xyz.openbmc_project.Inventory.Item.Dimm",
                    "CorrectableErrorCount");

            correctableErrorCount = correctableErrorCount + dimmErrCount;

            boost::asio::io_context io_conn;
            auto conn = std::make_shared<sdbusplus::asio::connection>(io_conn);
            conn->async_method_call(
                [this](boost::system::error_code ec) {
                    if (ec)
                    {
                        sd_journal_print(
                            LOG_ERR, "Failed to Set Dimm ecc error count \n");
                    }
                },
                "xyz.openbmc_project.PCIe", objectPath.c_str(),
                "org.freedesktop.DBus.Properties", "Set",
                "xyz.openbmc_project.Inventory.Item.Dimm",
                "CorrectableErrorCount",
                std::variant<uint16_t>(correctableErrorCount));
        }
    }
}

} // namespace apml
} // namespace ras
} // namespace amd
