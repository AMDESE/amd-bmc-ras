#include "apml_manager.hpp"

#include "config_manager.hpp"
#include "oem_cper.hpp"
#include "utils/cper.hpp"
#include "utils/util.hpp"

extern "C"
{
#include "apml_alertl_uevent.h"
#include "esmi_cpuid_msr.h"
#ifdef APML_NDA
#include "esmi_mailbox_nda.h"
#endif
#include "esmi_rmi.h"
#include "linux/amd-apml.h"
}

#include <nlohmann/json.hpp>
#include <phosphor-logging/lg2.hpp>
#include <phosphor-logging/log.hpp>

#include <chrono>
#include <set>

namespace amd
{
namespace ras
{
namespace apml
{
constexpr size_t base16 = 16;
constexpr size_t sbrmiControlRegister = 0x1;
constexpr size_t sbrmiStatusRegister = 0x02;
constexpr size_t sysMgmtCtrlErr = 0x4;
constexpr size_t shutdownError = 0x40;

constexpr size_t socket0 = 0;
constexpr size_t socket1 = 1;

constexpr auto secondNodeId = "2";

constexpr uint32_t badData = 0xBAADDA7A;
constexpr size_t fatalError = 1;
constexpr size_t resetHangErr = 0x2;

constexpr size_t pollingMode = 0;
constexpr size_t interruptMode = 1;
constexpr size_t mcaErr = 0;
constexpr size_t dramCeccErr = 1;
constexpr size_t pcieErr = 2;

static const char* getErrorTypeStr(uint8_t errType)
{
    switch (errType)
    {
        case mcaErr:
            return "MCA";
        case dramCeccErr:
            return "DRAM_CECC";
        case pcieErr:
            return "PCIE";
        default:
            return "UNKNOWN";
    }
}

static const char* getRequestTypeStr(uint8_t reqType)
{
    switch (reqType)
    {
        case pollingMode:
            return "POLLING";
        case interruptMode:
            return "INTERRUPT";
        default:
            return "UNKNOWN";
    }
}

// Chip-select number position in the DRAM CECC runtime error info dword.
//
// Hardware ordering (PPR Volume 5 Table 178 is being corrected to match,
// PLAT-217270):
//   [26] sub channel, [25:24] chip-select number, [23:21] PLR.
// PLR and the sub channel are not part of the DIMM index.
constexpr size_t chipSelNumPos = 24;
constexpr size_t mcaErrOverflow = 8;
constexpr size_t dramCeccErrOverflow = 16;
constexpr size_t pcieErrOverflow = 32;
constexpr size_t x86ExceptionBit = 0x80;
constexpr size_t byteMask = 0xFF;
constexpr size_t cfError = 0x6;

// While PMFW is not serving RMI commands, retry the platform initialization
// every platformInitRetrySec seconds, and log the failure only once every
// platformInitLogInterval attempts.
constexpr int64_t platformInitRetrySec = 1;
constexpr size_t platformInitLogInterval = 60;

constexpr size_t mcaIpidHiOffset = 0x2C;
constexpr uint32_t umcHardwareId = 0x96;
constexpr size_t crashdump = 1;
constexpr size_t shutdown = 2;
constexpr size_t blockId25 = 25;
constexpr uint16_t coreMcaHardwareId = 0xb0;
constexpr size_t coresPerCcd = 32;
constexpr size_t maxCoreIndex = 256;

// Upper bound on how long a multi-socket RAS event may wait for the
// remaining sockets to notify. Generous enough to cover APML retries during
// harvest, short enough that a dropped notification cannot stall all later
// RAS processing until the host reboots.
constexpr size_t alertCompletionTimeoutSec = 60;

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

Manager::Manager(amd::ras::config::Manager& manager,
                 sdbusplus::asio::object_server& objectServer,
                 std::shared_ptr<sdbusplus::asio::connection>& systemBus,
                 boost::asio::io_context& io, std::string& node) :
    amd::ras::Manager(manager, systemBus, node), objectServer(objectServer),
    io(io), pmfwRuntimeReady(false), platformInitialized(false),
    runtimeErrPollingSupported(false), resetDrivingErrorReceived(),
    McaErrorPollingEvent(nullptr), DramCeccErrorPollingEvent(nullptr),
    PcieAerErrorPollingEvent(nullptr), apmlAlertEvents(), mcaErrorHarvestMtx(),
    dramErrorHarvestMtx(), pcieErrorHarvestMtx(), alertCompletionTimer(nullptr)
{}

void Manager::onHostStateChanged(bool hostOff)
{
    lg2::info("Host state changed. Host is now {STATE}", "STATE",
              hostOff ? "OFF" : "ON");

    // A host reset can restore the SBRMI alert mask. Unmask it as soon as the
    // host is powered on so boot-time errors are not missed while waiting for
    // PMFW to become ready.
    if (!hostOff)
    {
        unmaskSbrmiAlertEarly();
    }
    else
    {
        // Nothing to initialize while the host is off. A new PMFW ready
        // notification restarts the initialization after the next boot.
        pmfwReadyRequested = false;
        cancelPlatformInitRetry();
        cancelUnmaskRetry();
        unmaskAttempts = 0;

        // The host is rebooting, so a reset-driving error latched for the
        // previous boot no longer applies. Clear it here instead of waiting
        // for PMFW ready: after a boot-time error PMFW may never become
        // ready, and the next boot-time error would be ignored.
        resetDrivingErrorReceived.assign(cpuCount, false);
    }
}

bool Manager::platformInitialize()
{
    if ((platformInitAttempts % platformInitLogInterval) == 0)
    {
        lg2::info("Initializing Platform over APML transport");
    }
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    struct processor_info platInfo[1];

    // A single, non-blocking attempt. This runs on the io_context thread, so
    // it must never wait for the processor to answer: while PMFW is not
    // serving RMI commands (for example during a boot-time error) a retry
    // loop here would stop the RAS alert handling. The caller retries from a
    // timer when pmfwRuntimeReady is still false.
    uint8_t socNum = 0;
    ret = esmi_get_processor_info(socNum, platInfo);

    if (ret != OOB_SUCCESS)
    {
        // Log the first failure and then once a minute to avoid flooding the
        // journal while PMFW is unavailable.
        if ((platformInitAttempts % platformInitLogInterval) == 0)
        {
            lg2::error("Failed to get processor info. RET: {RET}. Will retry "
                       "(attempt {ATTEMPT})",
                       "RET", ret, "ATTEMPT", platformInitAttempts + 1);
        }
        platformInitAttempts++;
        return false;
    }

    platformInitAttempts = 0;
    familyId = platInfo->family;

    if (platformInitialized == false)
    {
        if ((platInfo->family == whFamilyId) &&
            (std::find(whModels.begin(), whModels.end(), platInfo->model) !=
             whModels.end()))
        {
            legacyPlatform = (platInfo->family <= legacyPlatformFamilyId);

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
        pmfwRuntimeReady = true;
    }
    else
    {
        lg2::info(
            "Platform already initialized. Re-initializing after host state change");
        pmfwRuntimeReady = true;

        for (size_t i : socIndex)
        {
            clearSbrmiAlertMask(i);
        }

        // On re-ready after a PMFW off, the runtime polling timers were
        // cancelled in pmfwNotReadyHandler(). Re-arm them here (the first
        // initialization above starts them via runTimeErrorPolling()).
        if (runtimeErrPollingSupported == true)
        {
            runTimeErrorPolling();
        }
    }

    return true;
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
    McaErrorPollingEvent =
        new boost::asio::steady_timer(io, std::chrono::seconds(*pollingPeriod));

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

    DramCeccErrorPollingEvent =
        new boost::asio::steady_timer(io, std::chrono::seconds(*pollingPeriod));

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

    PcieAerErrorPollingEvent =
        new boost::asio::steady_timer(io, std::chrono::seconds(*pollingPeriod));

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
            "/usr/share/amd-bmc-ras/amd_ras_gpio_config" + node + ".json";
        std::string destPath =
            "/var/lib/amd-bmc-ras/amd_ras_gpio_config" + node + ".json";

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

    loadPlatformConfig();

    subscribePmfwSignals();
    currentHostStateMonitor();

    watchdogStateMatch = std::make_unique<sdbusplus::bus::match_t>(
        static_cast<sdbusplus::bus_t&>(*systemBus),
        "type='signal',member='PropertiesChanged', "
        "interface='org.freedesktop.DBus.Properties', "
        "arg0='xyz.openbmc_project.State.Watchdog'",
        [this](sdbusplus::message::message& message) {
            std::string intfName;
            std::map<std::string, std::variant<bool>> properties;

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
                lg2::debug("Enabled property not found in watchdog signal");
                return;
            }

            bool* currentTimerEnable = std::get_if<bool>(&(enabledIt->second));
            if (currentTimerEnable == nullptr)
            {
                lg2::error("Enabled property is not bool in watchdog signal");
                return;
            }

            lg2::info("Watchdog Enabled property changed to {STATE}", "STATE",
                      *currentTimerEnable ? "true" : "false");

            if (*currentTimerEnable == false)
            {
                std::string watchdogNode = node;
                if (watchdogNode.empty())
                {
                    watchdogNode = "0";
                }

                const std::string watchdogService =
                    "xyz.openbmc_project.Watchdog" + watchdogNode;
                const std::string watchdogPath =
                    "/xyz/openbmc_project/watchdog/host" + watchdogNode;

                std::string currentTimerUse;
                sdbusplus::bus::bus bus = sdbusplus::bus::new_default();
                try
                {
                    currentTimerUse = amd::ras::util::getProperty<std::string>(
                        bus, watchdogService.c_str(), watchdogPath.c_str(),
                        "xyz.openbmc_project.State.Watchdog",
                        "CurrentTimerUse");
                }
                catch (const std::exception& e)
                {
                    lg2::error(
                        "Watchdog property read failed for {SERVICE} at {PATH}: {ERROR}",
                        "SERVICE", watchdogService, "PATH", watchdogPath,
                        "ERROR", e.what());
                }

                lg2::info("CurrentTimerUse property is {STATE}", "STATE",
                          currentTimerUse);

                if (currentTimerUse ==
                    "xyz.openbmc_project.State.Watchdog.TimerUse.BIOSFRB2")
                {
                    lg2::info("BIOS post complete. Setting PCIE OOb config");
                    setPcieOobConfig();

                    lg2::info("Setting PCIE Error threshold");
                    setPcieErrThreshold();
                }
            }
        });
}

void Manager::pmfwReadyHandler()
{
    resetDrivingErrorReceived.assign(cpuCount, false);

    pmfwReadyRequested = true;
    platformInitAttempts = 0;
    initializeWhenReady();
}

void Manager::cancelPlatformInitRetry()
{
    if (platformInitRetryTimer != nullptr)
    {
        platformInitRetryTimer->cancel();
        platformInitRetryTimer.reset();
    }
}

void Manager::initializeWhenReady()
{
    cancelPlatformInitRetry();

    // Perform platform initialization now that the PMFW mailbox is available.
    // Guard against exceptions (e.g. unsupported family) so the service keeps
    // running to service system management control errors. platformInitialize()
    // starts runtime error polling on first init and re-arms it on re-ready.
    bool initialized = false;
    try
    {
        initialized = platformInitialize();
    }
    catch (const std::exception& e)
    {
        lg2::error("Platform initialization failed on PMFW ready: {ERROR}",
                   "ERROR", e.what());
        return;
    }

    if (!initialized)
    {
        // PMFW is not serving RMI commands yet. Do not block here: retry from
        // a timer so the alert handling keeps running in the meantime.
        platformInitRetryTimer = std::make_unique<boost::asio::steady_timer>(
            io, std::chrono::seconds(platformInitRetrySec));
        platformInitRetryTimer->async_wait(
            [this](const boost::system::error_code& ec) {
                if (ec)
                {
                    if (ec != boost::asio::error::operation_aborted)
                    {
                        lg2::error("Platform init retry timer error: {MSG}",
                                   "MSG", ec.message().c_str());
                    }
                    return;
                }
                if (pmfwReadyRequested)
                {
                    initializeWhenReady();
                }
            });
        return;
    }

    lg2::info("Platform initialization completed after PMFW ready");
    readCpuIds();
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

void Manager::pmfwNotReadyHandler()
{
    lg2::info("PMFW reported not ready for node {NODE}; stopping runtime "
              "polling",
              "NODE", node);

    // Keep the alert handlers armed so system management control errors are
    // still serviced without PMFW, but tear down platform initialization:
    // stop runtime error polling and clear pmfwRuntimeReady so runtime
    // validity checks are skipped until PMFW is ready again.
    pmfwRuntimeReady = false;

    // Stop any pending platform initialization retry
    pmfwReadyRequested = false;
    cancelPlatformInitRetry();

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

void Manager::deactivateRuntimeErrorPolling()
{
    lg2::info("Deactivating runtime error polling due to control fabric error "
              "(RasStatus[reset_ctrl_err])");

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

void Manager::configure()
{
    std::string gpioConfigFile =
        "/var/lib/amd-bmc-ras/amd_ras_gpio_config" + node + ".json";

    std::ifstream jsonFile(gpioConfigFile);
    if (!jsonFile.is_open())
    {
        throw sdbusplus::xyz::openbmc_project::Common::File::Error::Open();
    }

    nlohmann::json config;

    if (jsonFile.peek() == std::ifstream::traits_type::eof())
    {
        jsonFile.close();
        lg2::error("GPIO config file is empty: {FILE}", "FILE", gpioConfigFile);
        throw std::runtime_error("GPIO config file is empty");
    }

    jsonFile >> config;
    jsonFile.close();

    if (config.contains("Alert_Config") && config["Alert_Config"].is_array())
    {
        for (const auto& entry : config["Alert_Config"])
        {
            if (entry.contains("AlertHandle"))
            {
                const auto& apmlAlertl = entry["AlertHandle"];

                if (apmlAlertl.contains("Value"))
                {
                    alertHandleMode = apmlAlertl["Value"].get<std::string>();
                    lg2::error("alertHandleMode {APMLALERTLFLAG}\n",
                               "APMLALERTLFLAG", alertHandleMode);
                }
            }
            if (alertHandleMode == "GPIO")
            {
                if (entry.contains("GPIO_ALERT_LINES") &&
                    (entry.contains("GPIO_ALERT_LINES")))
                {
                    lg2::error("Reading GPIO_ALERT_LINES\n");
                    socketNames = entry["GPIO_ALERT_LINES"]
                                      .get<std::vector<std::string>>();
                }
            }
        }
    }
    if (alertHandleMode != "UEVENT" && alertHandleMode != "GPIO")
    {
        throw std::runtime_error("Invalid mode of Alert handling");
    }

    if (alertHandleMode == "GPIO")
    {
        validateGpioAlertTopology();
    }
}

void Manager::validateGpioAlertTopology() const
{
    if (socketNames.empty())
    {
        throw std::runtime_error(
            "Failed to read GPIO_ALERT_LINES from gpio_config.json file");
    }

    // Every configured socket must have an alert line. Registering callbacks
    // against a short list would index past the end of socketNames and leave
    // the service partially armed.
    if (socketNames.size() != cpuCount)
    {
        throw std::runtime_error(
            "GPIO_ALERT_LINES defines " + std::to_string(socketNames.size()) +
            " alert line(s) for the configured topology [" +
            socketTopologyStr() + "] of " + std::to_string(cpuCount) +
            " socket(s)");
    }

    std::set<std::string> seen;

    for (size_t i = 0; i < socketNames.size(); i++)
    {
        if (socketNames[i].empty())
        {
            throw std::runtime_error("GPIO_ALERT_LINES entry for socket P" +
                                     std::to_string(socIndex[i]) + " is empty");
        }

        if (!seen.insert(socketNames[i]).second)
        {
            throw std::runtime_error(
                "GPIO alert line " + socketNames[i] +
                " is assigned to more than one socket in GPIO_ALERT_LINES");
        }
    }
}

void Manager::registerEventHandler()
{
    lg2::info("Registering APML event handlers for {MODE} mode", "MODE",
              alertHandleMode);
    amd::ras::util::cper::createRecord(objectServer, systemBus, node);

    if (alertHandleMode == "UEVENT")
    {
        ud.resize(cpuCount);
        for (size_t i = 0; i < cpuCount; ++i)
        {
            // Register for RAS alerts via APML API
            apml_register_udev_monitor(&ud[i]);
            if (!ud[i].udev)
            {
                lg2::error("Invalid udev device\n");
                return;
            }
            if (!ud[i].mon)
            {
                lg2::error("Invalid udev monitor\n");
                apml_unregister_udev_monitor(&ud[i]);
                return;
            }
            lg2::info("Register to udev event is successful {CPU}\n", "CPU",
                      socIndex[i]);

            alertSrcHandler(&ud[i], socIndex[i]);
        }
    }
    else
    {
        gpioLines.resize(cpuCount);
        gpioEventDescriptors.reserve(cpuCount);

        for (size_t i = 0; i < cpuCount; ++i)
        {
            gpioEventDescriptors.emplace_back(io);

            if (!requestGPIOEvents(
                    socketNames[i],
                    std::bind(&ras::apml::Manager::alertEventHandler, this,
                              std::ref(gpioEventDescriptors[i]),
                              std::ref(gpioLines[i]), socIndex[i]),
                    gpioLines[i], gpioEventDescriptors[i]))
            {
                // A socket without an armed alert cannot report a fatal
                // error, so fail loudly instead of running half armed.
                releaseEventHandlers();
                throw std::runtime_error(
                    "Failed to register the alert line " + socketNames[i] +
                    " for socket P" + std::to_string(socIndex[i]));
            }
        }
    }

    // Unmask APML_ALERT_L now that the handlers are armed, without waiting
    // for PMFW, so boot-time errors raised before PMFW is ready are delivered.
    unmaskSbrmiAlertEarly();

    reconcilePmfwState();
}

void Manager::releaseEventHandlers()
{
    for (auto* timer : apmlAlertEvents)
    {
        if (timer != nullptr)
        {
            timer->cancel();
            delete timer;
        }
    }
    apmlAlertEvents.clear();

    if (alertHandleMode == "UEVENT")
    {
        if (!ud.empty())
        {
            releaseUdevReSrc();
            ud.clear();
        }
        return;
    }

    for (auto& descriptor : gpioEventDescriptors)
    {
        if (descriptor.is_open())
        {
            descriptor.cancel();
            descriptor.release();
        }
    }

    gpioEventDescriptors.clear();
    gpioLines.clear();
}

void Manager::releaseUdevReSrc()
{
    for (size_t i = 0; i < cpuCount; ++i)
    {
        apml_unregister_udev_monitor(&ud[i]);
    }
}

bool Manager::unmaskSbrmiAlert(uint8_t socNum, size_t attempts, bool logFailure)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    uint8_t buffer = 0;

    for (size_t attempt = 1; attempt <= attempts; attempt++)
    {
        ret = esmi_oob_read_byte(socNum, sbrmiControlRegister, SBRMI, &buffer);
        if (ret == OOB_SUCCESS)
        {
            break;
        }

        // Only the intermediate failures are logged here. The final failure
        // is reported once after the loop.
        if (logFailure && attempt < attempts)
        {
            lg2::error("Failed to read register: {REGISTER} (attempt "
                       "{ATTEMPT} of {TOTAL}). Retrying",
                       "REGISTER", lg2::hex, sbrmiControlRegister, "ATTEMPT",
                       attempt, "TOTAL", attempts);
        }
        if (attempt < attempts)
        {
            sleep(1);
        }
    }
    if (ret != OOB_SUCCESS)
    {
        if (logFailure)
        {
            lg2::error("Failed to read register: {REGISTER} after {TOTAL} "
                       "attempt(s)",
                       "REGISTER", lg2::hex, sbrmiControlRegister, "TOTAL",
                       attempts);
        }
        return false;
    }

    buffer = buffer & 0xBE;

    ret = esmi_oob_write_byte(socNum, sbrmiControlRegister, SBRMI, buffer);
    if (ret != OOB_SUCCESS)
    {
        lg2::error("Failed to write register: {REG}", "REG", lg2::hex,
                   sbrmiControlRegister);
        return false;
    }

    lg2::info("Write to register {REGISTER} is successful", "REGISTER",
              lg2::hex, sbrmiControlRegister);
    return true;
}

void Manager::cancelUnmaskRetry()
{
    if (unmaskRetryTimer != nullptr)
    {
        unmaskRetryTimer->cancel();
        unmaskRetryTimer.reset();
    }
}

void Manager::unmaskSbrmiAlertEarly()
{
    // Boot-time errors can be signaled before PMFW is ready, and PMFW may
    // never become ready after such an error. The SBRMI alert mask must be
    // cleared by then, otherwise APML_ALERT_L is not asserted and the BMC
    // never sees the error. This only clears the mask bit and does not touch
    // the alert status registers, so an error that is already latched is
    // still available to be harvested (it asserts the alert once unmasked).
    //
    // SBRMI may not answer right after the host powers on, so make a single
    // quick attempt per socket and retry from a timer until every socket is
    // unmasked. This never blocks the event loop. The retry stops once every
    // socket is unmasked or when the host powers off.
    cancelUnmaskRetry();

    const bool logAttempt = (unmaskAttempts % platformInitLogInterval) == 0;
    bool allUnmasked = true;

    for (size_t i : socIndex)
    {
        if (unmaskSbrmiAlert(static_cast<uint8_t>(i), 1, logAttempt))
        {
            if (unmaskAttempts == 0)
            {
                lg2::info("SBRMI alert mask cleared early for socket {SOC}",
                          "SOC", i);
            }
        }
        else
        {
            allUnmasked = false;
        }
    }

    if (allUnmasked)
    {
        if (unmaskAttempts > 0)
        {
            lg2::info("SBRMI alert mask cleared early on all sockets after "
                      "{COUNT} retries",
                      "COUNT", unmaskAttempts);
        }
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

    unmaskRetryTimer = std::make_unique<boost::asio::steady_timer>(
        io, std::chrono::seconds(platformInitRetrySec));
    unmaskRetryTimer->async_wait([this](const boost::system::error_code& ec) {
        if (ec)
        {
            if (ec != boost::asio::error::operation_aborted)
            {
                lg2::error("SBRMI unmask retry timer error: {MSG}", "MSG",
                           ec.message().c_str());
            }
            return;
        }
        unmaskSbrmiAlertEarly();
    });
}

void Manager::clearSbrmiAlertMask(uint8_t socNum)
{
    lg2::info("Clearing SBRMI alert mask for socket {SOC}", "SOC", socNum);
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    uint8_t buffer;

    if (!unmaskSbrmiAlert(socNum, 10))
    {
        return;
    }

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

    // Clear SBRMIx02 bit 3 (SwAsyncAlertSts) to re-arm error alert
    uint8_t sbrmiStatus;
    if (read_sbrmi_status(socNum, &sbrmiStatus) == OOB_SUCCESS)
    {
        if (sbrmiStatus & 0x08)
        {
            lg2::info(
                "Socket {SOC}: SBRMIx02 bit 3 is set. Clearing it to re-arm error alert",
                "SOC", socNum);
            // Register 0x02 is write-one-to-clear, write 0x08 to clear bit 3
            ret = esmi_oob_write_byte(socNum, sbrmiStatusRegister, SBRMI, 0x08);
            if (ret != OOB_SUCCESS)
            {
                lg2::error("Socket {SOC}: Failed to clear SBRMIx02 bit 3",
                           "SOC", socNum);
            }
        }
    }
    else
    {
        lg2::error("Socket {SOC}: Failed to read SBRMIx02 status", "SOC",
                   socNum);
    }
}

void Manager::alertSrcHandler(struct apml_udev_monitor* udev_mon,
                              uint8_t socket)
{
    uint8_t soc_num = (node == secondNodeId) ? socket1 : socket0;
    uint32_t src = 0;
    bool block = false;
    oob_status_t ret;

    ret = monitor_ras_alert(udev_mon->mon, block, &soc_num, &src);
    if (ret == OOB_SUCCESS)
    {
        lg2::debug("APML alert received from socket {SOC} with source {SRC}",
                   "SOC", soc_num, "SRC", src);
        if (rcd == nullptr)
        {
            rcd = std::make_shared<FatalCperRecord>();
        }
        if (socket == soc_num)
        {
            decodeInterrupt(soc_num, src);
        }
    }
    else if (ret == OOB_FILE_ERROR || ret == OOB_INTERRUPTED)
    {
        lg2::error("Error monitoring the alertl udev events Err: {ERRNO}",
                   "ERRNO", ret);
        return;
    }

    auto socketIndex = std::find(socIndex.begin(), socIndex.end(),
                                 static_cast<size_t>(socket));
    size_t alertIndex = 0;
    if (socketIndex != socIndex.end())
    {
        alertIndex = std::distance(socIndex.begin(), socketIndex);
    }
    else
    {
        alertIndex = static_cast<size_t>(socket);
    }

    if (apmlAlertEvents.size() <= alertIndex)
    {
        apmlAlertEvents.resize(alertIndex + 1, nullptr);
    }
    if (apmlAlertEvents[alertIndex] != nullptr)
    {
        apmlAlertEvents[alertIndex]->cancel();
        delete apmlAlertEvents[alertIndex];
        apmlAlertEvents[alertIndex] = nullptr;
    }

    apmlAlertEvents[alertIndex] =
        new boost::asio::steady_timer(io, std::chrono::seconds(1));
    apmlAlertEvents[alertIndex]->async_wait([this, udev_mon, socket,
                                             alertIndex](
                                                const boost::system::error_code
                                                    ec) {
        if (ec)
        {
            if (ec == boost::asio::error::operation_aborted)
            {
                lg2::debug(
                    "APML alert handler timer canceled during host shutdown");
                return;
            }
            lg2::error("APML alert handler error: {ERROR}", "ERROR",
                       ec.message().c_str());
            return;
        }

        if (apmlAlertEvents.size() > alertIndex)
        {
            if (apmlAlertEvents[alertIndex] != nullptr)
            {
                delete apmlAlertEvents[alertIndex];
                apmlAlertEvents[alertIndex] = nullptr;
            }
        }
        alertSrcHandler(udev_mon, socket);
    });
}

bool Manager::requestGPIOEvents(
    const std::string& name, const std::function<void()>& handler,
    gpiod::line& gpioLine,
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

        // Set up asynchronous wait for events
        gpioEventDescriptor.async_wait(
            boost::asio::posix::stream_descriptor::wait_read,
            [&name, handler](const boost::system::error_code ec) {
                if (ec)
                {
                    if (ec == boost::asio::error::operation_aborted)
                    {
                        lg2::debug(
                            "GPIO alert handler for {GPIO} canceled during shutdown",
                            "GPIO", name);
                        return;
                    }
                    lg2::error("GPIO alert handler error for {GPIO}: {ERROR}",
                               "GPIO", name, "ERROR", ec.message().c_str());
                    return;
                }
                handler();
            });
    }
    catch (const std::exception& e)
    {
        lg2::error("Failed to arm GPIO alert line {GPIO}: {ERROR}", "GPIO",
                   name, "ERROR", e.what());
        return false;
    }

    return true;
}

void Manager::alertEventHandler(
    boost::asio::posix::stream_descriptor& apmlAlertEvent,
    const gpiod::line& alertLine, size_t socket)
{
    // This runs from the asio event loop. Report failures here instead of
    // letting an exception escape and terminate amd-bmc-ras, so the
    // remaining sockets keep their diagnostics and the service stays up.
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
        lg2::error("Socket P{SOC}: GPIO alert handling failed: {ERROR}", "SOC",
                   socket, "ERROR", e.what());
    }

    apmlAlertEvent.async_wait(
        boost::asio::posix::stream_descriptor::wait_read,
        [this, alertLine, socket, apmlAlertEventPtr = &apmlAlertEvent](
            const boost::system::error_code& ec) mutable {
            if (ec)
            {
                if (ec == boost::asio::error::operation_aborted)
                {
                    lg2::debug(
                        "GPIO APML alert event canceled during shutdown");
                    return;
                }
                lg2::error("APML alert handler error: {ERROR}", "ERROR",
                           ec.message().c_str());
                return;
            }
            alertEventHandler(*apmlAlertEventPtr, alertLine, socket);
        });
}

void Manager::harvestRuntimeErrors(
    uint8_t errorPollingType,
    std::vector<struct ras_rt_valid_err_inst>& instVec)
{
    uint32_t* severity = nullptr;
    uint64_t* checkInfo = nullptr;
    uint32_t highestSeverity;
    uint32_t sectionDesSize;
    uint32_t sectionSize;
    uint64_t thresholdCount = 1;

    uint16_t sectionCount = 0;
    for (const auto& inst : instVec)
    {
        sectionCount += inst.number_of_inst;
    }

    severity = new uint32_t[sectionCount];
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

        for (size_t idx = 0; idx < instVec.size(); ++idx)
        {
            if (instVec[idx].number_of_inst != 0)
            {
                dumpProcErrorSection(mcaPtr, socIndex[idx], instVec[idx],
                                     mcaErr, sectionStart, severity, checkInfo);

                amd::ras::util::cper::dumpProcErrorInfoSection(
                    mcaPtr, sectionStart, instVec[idx].number_of_inst,
                    sectionCount, checkInfo, idx, cpuId);

                sectionStart += instVec[idx].number_of_inst;
            }
        }

        amd::ras::util::cper::calculateSeverity(
            severity, sectionCount, &highestSeverity, runtimeMcaErr);

        amd::ras::util::cper::dumpHeader(mcaPtr, sectionCount, highestSeverity,
                                         runtimeMcaErr, boardId, recordId);

        amd::ras::util::cper::dumpErrorDescriptor(
            mcaPtr, sectionCount, runtimeMcaErr, severity, progId, socIndex);

        amd::ras::util::cper::createFile(mcaPtr, runtimeMcaErr, sectionCount,
                                         errCount, node);

        amd::ras::util::cper::exportToDBus(errCount, mcaPtr->Header.TimeStamp,
                                           objectServer, systemBus, node);
        amd::ras::util::cper::updateIndexFile(errCount, node);

        // Per-socket CPU error counting for runtime MCA errors.
        // Sections were packed in socket order, so walk the same layout here.
        uint16_t socketSectionStart = 0;
        for (size_t idx = 0; idx < instVec.size(); ++idx)
        {
            if (instVec[idx].number_of_inst != 0)
            {
                uint16_t socketSectionEnd =
                    socketSectionStart + instVec[idx].number_of_inst;
                countRuntimeMcaErrors(socIndex[idx], socketSectionStart,
                                      socketSectionEnd);
                socketSectionStart = socketSectionEnd;
            }
        }

        thresholdCount = configMgr.getThresholdCount("McaErrThresholdEnable",
                                                     "McaErrThresholdCount");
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

        for (size_t idx = 0; idx < instVec.size(); ++idx)
        {
            if (instVec[idx].number_of_inst != 0)
            {
                dumpProcErrorSection(dramPtr, socIndex[idx], instVec[idx],
                                     dramCeccErr, sectionStart, severity,
                                     checkInfo);
                amd::ras::util::cper::dumpProcErrorInfoSection(
                    dramPtr, sectionStart, instVec[idx].number_of_inst,
                    sectionCount, checkInfo, idx, cpuId);

                sectionStart += instVec[idx].number_of_inst;
            }
        }

        amd::ras::util::cper::calculateSeverity(
            severity, sectionCount, &highestSeverity, runtimeDramErr);

        amd::ras::util::cper::dumpHeader(dramPtr, sectionCount, highestSeverity,
                                         runtimeDramErr, boardId, recordId);

        amd::ras::util::cper::dumpErrorDescriptor(
            dramPtr, sectionCount, runtimeDramErr, severity, progId, socIndex);

        amd::ras::util::cper::createFile(dramPtr, runtimeDramErr, sectionCount,
                                         errCount, node);

        amd::ras::util::cper::exportToDBus(errCount, dramPtr->Header.TimeStamp,
                                           objectServer, systemBus, node);
        amd::ras::util::cper::updateIndexFile(errCount, node);
        thresholdCount = configMgr.getThresholdCount(
            "DramCeccErrThresholdEnable", "DramCeccErrThresholdCount");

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

        for (size_t idx = 0; idx < instVec.size(); ++idx)
        {
            if (instVec[idx].number_of_inst != 0)
            {
                dumpProcErrorSection(pciePtr, socIndex[idx], instVec[idx],
                                     pcieErr, sectionStart, severity,
                                     checkInfo);

                sectionStart += instVec[idx].number_of_inst;
            }
        }

        amd::ras::util::cper::calculateSeverity(
            severity, sectionCount, &highestSeverity, runtimePcieErr);

        amd::ras::util::cper::dumpHeader(pciePtr, sectionCount, highestSeverity,
                                         runtimePcieErr, boardId, recordId);

        amd::ras::util::cper::dumpErrorDescriptor(
            pciePtr, sectionCount, runtimePcieErr, severity, progId, socIndex);

        amd::ras::util::cper::createFile(pciePtr, runtimePcieErr, sectionCount,
                                         errCount, node);

        amd::ras::util::cper::exportToDBus(errCount, pciePtr->Header.TimeStamp,
                                           objectServer, systemBus, node);
        amd::ras::util::cper::updateIndexFile(errCount, node);
        thresholdCount = configMgr.getThresholdCount("PcieErrThresholdEnable",
                                                     "PcieErrThresholdCount");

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
    for (size_t idx = 0; idx < instVec.size(); ++idx)
    {
        if (instVec[idx].number_of_inst != 0)
        {
            configMgr.incrementCorrectableOtherError(socIndex[idx],
                                                     thresholdCount);
        }
    }
    configMgr.updateErrorCountDbus();
    configMgr.saveErrorCounts();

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

    if (pmfwRuntimeReady == true)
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
    std::vector<struct ras_rt_valid_err_inst> instVec(cpuCount);
    std::vector<oob_status_t> retVec(cpuCount, OOB_MAILBOX_CMD_UNKNOWN);
    struct ras_rt_err_req_type rt_err_category;

    rt_err_category.err_type = errType;
    rt_err_category.req_type = reqType;

    for (size_t i = 0; i < cpuCount; ++i)
    {
        memset(&instVec[i], 0, sizeof(instVec[i]));
        retVec[i] =
            runTimeErrValidityCheck(socIndex[i], rt_err_category, &instVec[i]);
    }

    bool hasErrors = false;
    for (size_t i = 0; i < cpuCount; ++i)
    {
        if ((retVec[i] == OOB_SUCCESS) && (instVec[i].number_of_inst > 0))
        {
            hasErrors = true;
            break;
        }
    }

    if (hasErrors)
    {
        lg2::info(
            "Harvesting runtime error. Error Type: {ERRTYPE} Request Type: {REQTYPE}",
            "ERRTYPE", getErrorTypeStr(errType), "REQTYPE",
            getRequestTypeStr(reqType));

        if (errType == mcaErr)
        {
            if (mcaPtr == nullptr)
            {
                mcaPtr = std::make_shared<McaRuntimeCperRecord>();
            }
            harvestRuntimeErrors(errType, instVec);
        }
        else if (errType == dramCeccErr)
        {
            if (reqType == pollingMode)
            {
                for (size_t i = 0; i < cpuCount; ++i)
                {
                    if (instVec[i].number_of_inst != 0)
                    {
                        harvestDramCeccErrorCounters(instVec[i], socIndex[i]);
                    }
                }
            }
            else if (reqType == interruptMode)
            {
                if (dramPtr == nullptr)
                {
                    dramPtr = std::make_shared<McaRuntimeCperRecord>();
                }
                harvestRuntimeErrors(errType, instVec);
            }
        }
        else if (errType == pcieErr)
        {
            if (pciePtr == nullptr)
            {
                pciePtr = std::make_shared<PcieRuntimeCperRecord>();
            }
            harvestRuntimeErrors(errType, instVec);
        }
    }
}

void Manager::getLastTransAddr(const std::shared_ptr<FatalCperRecord>& fatalPtr,
                               uint8_t socNum, size_t sectionIdx)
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

                    fatalPtr->ErrorRecord[sectionIdx]
                        .DfDumpData.LastTransAddr[n]
                        .WdtData[offset] = data;
                }
                n++;
            }
        }
    }
}

inline bool retryUncoreDump(
    uint8_t socNum, uint16_t instanceNum, int64_t* apmlRetryCount,
    uncore_ift_validity_check& resp, uncore_dbg_log_dump_din& dataIn,
    uncore_dbg_log_dump_dout& dataOut)
{
    uint16_t retryCount = *apmlRetryCount;

    while (retryCount > 0)
    {
        memset(&dataIn, 0, sizeof(dataIn));

        dataIn.offsets = resp.bytes / BIT(2);
        dataIn.index = instanceNum;

        int ret = get_ras_uncore_dbg_log_dump(socNum, dataIn, &dataOut);

        if (ret == OOB_SUCCESS)
        {
            return true;
        }

        retryCount--;
        usleep(1);
    }

    return false;
}

void Manager::harvestUncoreIftDump(
    const std::shared_ptr<FatalCperRecord>& fatalPtr, uint8_t socNum,
    size_t sectionIdx, int64_t* apmlRetryCount, uint16_t& debugLogIdOffset)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    uint16_t retries = 0;
    uint16_t instanceNum = 0;
    struct uncore_ift_validity_check resp;
    struct uncore_dbg_log_dump_din dataIn;
    struct uncore_dbg_log_dump_dout dataOut;

    while (ret != OOB_SUCCESS)
    {
        retries++;

        ret = get_bmc_ras_uncore_ift_validity_check(socNum, &resp);

        if (ret == OOB_SUCCESS)
        {
            lg2::info("Socket: {SOCKET},Debug Log ID : {ID} read successful,"
                      "Block instance : {INST} , Err log length : {LEN}",
                      "SOCKET", socNum, "ID", blockId25, "INST", resp.instances,
                      "LEN", resp.bytes);
            break;
        }

        if (retries > *apmlRetryCount)
        {
            lg2::error("Socket: {SOCKET},Debug Log ID : {ID} read failed", "ID",
                       blockId25, "SOCKET", socNum);

            /*If 5Bh command fails ,0xBAADDA7A is written thrice in the PCIE
             * dump region*/
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = blockId25;
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = badData;
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = badData;
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = badData;

            break;
        }
    }
    if (ret == OOB_SUCCESS)
    {
        if (resp.instances != 0)
        {
            uint32_t debugLogIdHeader =
                (static_cast<uint32_t>(resp.bytes) << 16) |
                (static_cast<uint32_t>(resp.instances) << 8) |
                static_cast<uint32_t>(blockId25);

            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = debugLogIdHeader;

            while (instanceNum < resp.instances)
            {
                memset(&dataIn, 0, sizeof(dataIn));

                // Convert bytes to 32-bit word offsets (BIT(2) = 4)
                dataIn.offsets = resp.bytes / BIT(2);
                /* DF block ID instance */
                dataIn.index = instanceNum;

                std::unique_ptr<uint32_t[]> offsets_data_ptr(
                    new uint32_t[dataIn.offsets]);
                dataOut.offsets_data = offsets_data_ptr.get();

                ret = get_ras_uncore_dbg_log_dump(socNum, dataIn, &dataOut);

                if (ret)
                {
                    bool success =
                        retryUncoreDump(socNum, instanceNum, apmlRetryCount,
                                        resp, dataIn, dataOut);

                    if (!success)
                    {
                        lg2::error("Failed to read debug log dump for "
                                   "debug log ID : 25");

                        for (size_t i = 0; i < dataIn.offsets; i++)
                        {
                            dataOut.offsets_data[i] = badData;
                        }
                    }
                }

                for (size_t i = 0; i < dataIn.offsets; i++)
                {
                    fatalPtr->ErrorRecord[sectionIdx]
                        .DebugLogIdData[debugLogIdOffset++] =
                        dataOut.offsets_data[i];
                }

                instanceNum++;
            }
        }
    }
}

void Manager::harvestDebugLogDump(
    const std::shared_ptr<FatalCperRecord>& fatalPtr, uint8_t socNum,
    size_t sectionIdx, uint8_t blkId, int64_t* apmlRetryCount,
    uint16_t& debugLogIdOffset)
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
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = blkId;
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = badData;
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = badData;
            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = badData;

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

            fatalPtr->ErrorRecord[sectionIdx]
                .DebugLogIdData[debugLogIdOffset++] = debugLogIdHeader;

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

                    fatalPtr->ErrorRecord[sectionIdx]
                        .DebugLogIdData[debugLogIdOffset++] = data;
                }
                n++;
            }
        }
    }
}

void Manager::harvestX86ExceptionData(uint8_t socNum)
{
    size_t cpuIdx = 0;
    if (!toLogicalIndex(socNum, cpuIdx))
    {
        lg2::error("x86 exception reported for socket P{SOC}, which is not "
                   "part of the configured topology [{TOPOLOGY}]. Dropping "
                   "the event.",
                   "SOC", socNum, "TOPOLOGY", socketTopologyStr());
        return;
    }

    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    uint16_t retries = 0;
    struct ras_dbg_log_chk_out validityCheck;
    constexpr uint8_t dbgLogBlockId = 24;

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* apmlRetryCount = std::get_if<int64_t>(&apmlRetry);

    /*
     * Step 1: Issue BMC_RAS_DBG_LOG_VALIDITY_CHECK to get the number of
     * debug log instances for cores that detected x86 exceptions.
     * Response format:
     *   [24:16] = error log length in bytes per instance
     *   [15:0]  = number of debug log instances (0..32768)
     * Number of cores = instances / 128 (instancesPerCore)
     */
    while (ret != OOB_SUCCESS)
    {
        retries++;
        ret = bmc_ras_dbg_log_validity_check(socNum, dbgLogBlockId,
                                             &validityCheck);

        if (ret == OOB_SUCCESS)
        {
            uint16_t errLogLen = validityCheck.err_log_len;
            lg2::info(
                "Socket {SOCKET}: x86 exception debug log validity check OK. "
                "Instances: {INST}, Log length: {LEN}",
                "SOCKET", socNum, "INST", validityCheck.num_instances, "LEN",
                errLogLen);
            break;
        }

        if (retries > *apmlRetryCount)
        {
            lg2::error("Socket {SOCKET}: Failed to get x86 exception debug log "
                       "validity check",
                       "SOCKET", socNum);
            return;
        }
        sleep(1);
    }

    uint16_t totalInstances = validityCheck.num_instances;
    uint16_t logLenPerInstance = validityCheck.err_log_len;

    if (totalInstances == 0)
    {
        lg2::info("Socket {SOCKET}: No x86 exception instances to harvest",
                  "SOCKET", socNum);
        return;
    }

    /*
     * Calculate number of affected cores.
     * Per the spec, each core generates instancesPerCore (128) instances.
     */
    uint16_t numCores = totalInstances / instancesPerCore;
    if (numCores == 0)
    {
        numCores = 1;
    }

    lg2::info("Socket {SOCKET}: x86 exception detected on {CORES} core(s), "
              "total instances: {INST}, log length per instance: {LEN} bytes",
              "SOCKET", socNum, "CORES", numCores, "INST", totalInstances,
              "LEN", logLenPerInstance);

    /*
     * Step 2: Allocate CPER record. One section per affected core.
     */
    uint16_t sectionCount = numCores;
    uint32_t payloadWordsPerInstance =
        ((logLenPerInstance % 4) ? 1 : 0) + (logLenPerInstance >> 2);
    uint32_t payloadBytesPerCore =
        instancesPerCore * payloadWordsPerInstance * sizeof(uint32_t);

    if (coreDebugDumpPtr == nullptr)
    {
        coreDebugDumpPtr = std::make_shared<CoreDebugDumpCperRecord>();
    }

    coreDebugDumpPtr->SectionDescriptor =
        new EFI_ERROR_SECTION_DESCRIPTOR[sectionCount];
    std::memset(coreDebugDumpPtr->SectionDescriptor, 0,
                sectionCount * sizeof(EFI_ERROR_SECTION_DESCRIPTOR));

    coreDebugDumpPtr->DebugDumpSection = new CoreDebugDumpSection[sectionCount];
    std::memset(coreDebugDumpPtr->DebugDumpSection, 0,
                sectionCount * sizeof(CoreDebugDumpSection));

    uint32_t errorSeverity = amd::ras::util::cper::sevInformational;
    amd::ras::util::cper::dumpHeader(coreDebugDumpPtr, sectionCount,
                                     errorSeverity, coreDebugDumpErr, boardId,
                                     recordId);

    uint32_t* severity = new uint32_t[sectionCount];
    for (uint16_t i = 0; i < sectionCount; i++)
    {
        severity[i] = amd::ras::util::cper::sevInformational;
    }
    amd::ras::util::cper::dumpErrorDescriptor(
        coreDebugDumpPtr, sectionCount, coreDebugDumpErr, severity, progId,
        socIndex);
    delete[] severity;

    /*
     * Step 3: For each core, allocate payload and harvest using
     * BMC_RAS_DBG_LOG_DUMP (read_ras_df_err_dump).
     * The BMC sends the dump command for each core's set of 128 instances.
     */
    uint32_t totalRecordLength =
        sizeof(EFI_COMMON_ERROR_RECORD_HEADER) +
        (sizeof(EFI_ERROR_SECTION_DESCRIPTOR) * sectionCount);

    uint32_t sectionBodyOffset = totalRecordLength;

    for (uint16_t coreIdx = 0; coreIdx < numCores; coreIdx++)
    {
        uint32_t sectionSize =
            sizeof(CoreDebugDumpHeader) + payloadBytesPerCore;

        /* Populate the section header */
        amd::ras::util::cper::dumpCoreDebugDumpHeader(coreDebugDumpPtr, coreIdx,
                                                      cpuIdx, cpuId);

        /* Allocate payload for this core */
        coreDebugDumpPtr->DebugDumpSection[coreIdx].payload =
            new uint32_t[instancesPerCore * payloadWordsPerInstance];
        std::memset(coreDebugDumpPtr->DebugDumpSection[coreIdx].payload, 0,
                    payloadBytesPerCore);

        /* Update section descriptor offsets */
        coreDebugDumpPtr->SectionDescriptor[coreIdx].SectionOffset =
            sectionBodyOffset;
        coreDebugDumpPtr->SectionDescriptor[coreIdx].SectionLength =
            sectionSize;

        sectionBodyOffset += sectionSize;

        /* Harvest debug log data for this core's instances */
        uint16_t baseInstance = coreIdx * instancesPerCore;
        uint32_t payloadOffset = 0;
        struct ras_dbg_log_in logInput = {0, 0, 0};

        for (uint16_t inst = 0; inst < instancesPerCore; inst++)
        {
            bool apmlHang = false;

            for (uint32_t offset = 0; offset < payloadWordsPerInstance;
                 offset++)
            {
                uint32_t data = 0;

                if (!apmlHang)
                {
                    memset(&logInput, 0, sizeof(logInput));
                    logInput.offset = offset * 4;
                    logInput.dbg_log_block_id = dbgLogBlockId;
                    logInput.instance_index = baseInstance + inst;

                    ret = bmc_ras_dbg_log_dump(socNum, logInput, &data);

                    if (ret != OOB_SUCCESS)
                    {
                        int64_t retryCount = *apmlRetryCount;
                        while (retryCount > 0)
                        {
                            memset(&logInput, 0, sizeof(logInput));
                            logInput.offset = offset * 4;
                            logInput.dbg_log_block_id = dbgLogBlockId;
                            logInput.instance_index = baseInstance + inst;

                            ret = bmc_ras_dbg_log_dump(socNum, logInput, &data);
                            if (ret == OOB_SUCCESS)
                            {
                                break;
                            }
                            retryCount--;
                            sleep(1);
                        }
                        if (ret != OOB_SUCCESS)
                        {
                            lg2::error(
                                "Socket {SOCKET}: Failed to read x86 "
                                "debug dump, core {CORE}, instance {INST}, "
                                "offset {OFFSET}",
                                "SOCKET", socNum, "CORE", coreIdx, "INST", inst,
                                "OFFSET", offset);
                            data = badData;
                            apmlHang = true;
                        }
                    }
                }

                coreDebugDumpPtr->DebugDumpSection[coreIdx]
                    .payload[payloadOffset++] = data;
            }
        }
    }

    /* Update total record length in header */
    coreDebugDumpPtr->Header.RecordLength = sectionBodyOffset;

    /* Step 4: Create the CPER file and export to D-Bus */
    amd::ras::util::cper::createFile(coreDebugDumpPtr, coreDebugDumpErr,
                                     sectionCount, errCount, node);

    amd::ras::util::cper::exportToDBus(errCount,
                                       coreDebugDumpPtr->Header.TimeStamp,
                                       objectServer, systemBus, node);
    amd::ras::util::cper::updateIndexFile(errCount, node);

    std::string rasErrMsg =
        "x86 exception core debug dump harvested successfully";
    sd_journal_send("MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i", LOG_INFO,
                    "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                    "REDFISH_MESSAGE_ARGS=%s", rasErrMsg.c_str(), NULL);

    /* Step 5: Cleanup */
    for (uint16_t i = 0; i < sectionCount; i++)
    {
        delete[] coreDebugDumpPtr->DebugDumpSection[i].payload;
        coreDebugDumpPtr->DebugDumpSection[i].payload = nullptr;
    }
    delete[] coreDebugDumpPtr->DebugDumpSection;
    coreDebugDumpPtr->DebugDumpSection = nullptr;
    delete[] coreDebugDumpPtr->SectionDescriptor;
    coreDebugDumpPtr->SectionDescriptor = nullptr;
    coreDebugDumpPtr = nullptr;
}

void Manager::harvestMcaDataBanks(uint8_t socNum,
                                  struct ras_df_err_chk errorCheck)
{
    uint16_t n = 0;
    uint16_t maxOffset32;
    uint32_t buffer;
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    bool uncorrectableError = false;
    std::set<size_t> errorCores;

    amd::ras::config::Manager::AttributeValue sigIdOffsetVal =
        configMgr.getAttribute("SigIdOffset");
    std::vector<std::string>* sigIDOffset =
        std::get_if<std::vector<std::string>>(&sigIdOffsetVal);

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* apmlRetryCount = std::get_if<int64_t>(&apmlRetry);

    size_t sectionIdx = 0;
    if (!toLogicalIndex(socNum, sectionIdx))
    {
        lg2::error("Fatal error reported for socket P{SOC}, which is not part "
                   "of the configured topology [{TOPOLOGY}]. Dropping the "
                   "event.",
                   "SOC", socNum, "TOPOLOGY", socketTopologyStr());
        return;
    }

    initFatalCperRecord(fatalSectionCount());

    amd::ras::util::cper::dumpProcessorError(rcd, sectionIdx, cpuId,
                                             errorCheck.df_block_instances);
    const bool mcaPayloadReady = amd::ras::util::cper::dumpContext(
        rcd, errorCheck.df_block_instances, errorCheck.err_log_len, sectionIdx,
        ppin, uCode, contextType);

    uint8_t blkId;

    getLastTransAddr(rcd, socNum, sectionIdx);

    uint16_t debugLogIdOffset = 0;
    union ras_df_err_dump dfError = {0};

    for (blkId = 0; blkId < blockId.size(); blkId++)
    {
        if (blockId[blkId] == blockId25)
        {
            harvestUncoreIftDump(rcd, socNum, sectionIdx, apmlRetryCount,
                                 debugLogIdOffset);
        }
        else
        {
            harvestDebugLogDump(rcd, socNum, sectionIdx, blockId[blkId],
                                apmlRetryCount, debugLogIdOffset);
        }
    }

    // Debug-log dumps above do not use the MCA buffer. Bank harvest does.
    if (!mcaPayloadReady)
    {
        return;
    }

    maxOffset32 = ((errorCheck.err_log_len % 4) ? 1 : 0) +
                  (errorCheck.err_log_len >> 2);

    // dumpContext() sized the MCA payload; use the count it actually stored.
    uint16_t blockInstances = rcd->ErrorRecord[sectionIdx].mcaBankCount;

    lg2::info("Number of Valid MCA bank: {NUMBANKS}", "NUMBANKS",
              blockInstances);
    lg2::info("Number of 32 Bit Words:{MAX_OFFSET}", "MAX_OFFSET", maxOffset32);

    while (n < blockInstances)
    {
        for (uint32_t offset = 0; offset < maxOffset32; offset++)
        {
            memset(&buffer, 0, sizeof(buffer));
            memset(&dfError, 0, sizeof(dfError));
            /* Offset */
            dfError.input[0] = offset * 4;
            /* DF block ID */
            dfError.input[1] = 32;
            /* DF block ID instance */
            dfError.input[2] = n;

            ret = read_ras_df_err_dump(socNum, dfError, &buffer);

            if (ret != OOB_SUCCESS)
            {
                while (*apmlRetryCount > 0)
                {
                    memset(&buffer, 0, sizeof(buffer));
                    memset(&dfError, 0, sizeof(dfError));
                    /* Offset */
                    dfError.input[0] = offset * 4;
                    /* DF block ID */
                    dfError.input[1] = 32;
                    /* DF block ID instance */
                    dfError.input[2] = n;

                    ret = read_ras_df_err_dump(socNum, dfError, &buffer);

                    if (ret == OOB_SUCCESS)
                    {
                        break;
                    }
                    (*apmlRetryCount)--;
                    sleep(1);
                }
                if (ret != OOB_SUCCESS)
                {
                    lg2::error("Socket {SOCKET} : Failed to get MCA bank data "
                               "from Bank:{N}, Offset:{OFFSET}",
                               "SOCKET", socNum, "N", n, "OFFSET", lg2::hex,
                               offset);
                    amd::ras::util::cper::setFatalMcaDword(
                        rcd->ErrorRecord[sectionIdx], n, offset,
                        badData); // Write BAADDA7A pattern on error
                    continue;
                }

            } // if (ret != OOB_SUCCESS)

            amd::ras::util::cper::setFatalMcaDword(rcd->ErrorRecord[sectionIdx],
                                                   n, offset, buffer);
        } // for loop

        n++;
    }

    processMcaBankSignatures(sectionIdx, blockInstances);

    uint32_t ipidOffsetLo = std::stoul((*sigIDOffset)[2], nullptr, base16);
    uint32_t ipidOffsetHi = std::stoul((*sigIDOffset)[3], nullptr, base16);
    uint32_t statusOffsetHi = std::stoul((*sigIDOffset)[5], nullptr, base16);

    for (uint16_t bank = 0; bank < blockInstances; bank++)
    {
        uint32_t mcaStatusHi = amd::ras::util::cper::fatalMcaDwordAt(
            rcd->ErrorRecord[sectionIdx], bank, statusOffsetHi / 4);

        uint32_t mcaIpidLo = amd::ras::util::cper::fatalMcaDwordAt(
            rcd->ErrorRecord[sectionIdx], bank, ipidOffsetLo / 4);
        uint32_t mcaIpidHi = amd::ras::util::cper::fatalMcaDwordAt(
            rcd->ErrorRecord[sectionIdx], bank, ipidOffsetHi / 4);

        if (mcaStatusHi & (1 << 29))
        {
            uncorrectableError = true;
        }

        decodeIpidForCore(socNum, mcaIpidHi, mcaIpidLo, errorCores);
    }

    updatePerCoreErrorCounts(socNum, uncorrectableError, errorCores);
}

void Manager::updatePerCoreErrorCounts(uint8_t socNum, bool uncorrectableError,
                                       const std::set<size_t>& errorCores)
{
    if (!errorCores.empty())
    {
        for (size_t core : errorCores)
        {
            if (uncorrectableError)
            {
                configMgr.incrementNoncorrectableCPUError(socNum, core);
                lg2::info(
                    "Socket {SOCKET}: Incrementing non-correctable CPU error count "
                    "for core {CORE}",
                    "SOCKET", socNum, "CORE", core);
            }
            else
            {
                configMgr.incrementCorrectableCPUError(socNum, core);
                lg2::info(
                    "Socket {SOCKET}: Incrementing correctable CPU error count "
                    "for core {CORE}",
                    "SOCKET", socNum, "CORE", core);
            }
        }
    }
    else
    {
        configMgr.incrementNoncorrectableOtherError(socNum);
        lg2::info("Socket {SOCKET}: No per-core bank identified, "
                  "Incrementing non-correctable Other error count",
                  "SOCKET", socNum);
    }
}

void Manager::countRuntimeMcaErrors(uint8_t socNum, uint16_t startIdx,
                                    uint16_t endIdx)
{
    bool uncorrectableError = false;
    std::set<size_t> errorCores;

    for (uint16_t i = startIdx; i < endIdx; i++)
    {
        uint32_t mcaStatusHi = mcaPtr->McaErrorInfo[i].DumpData[3]; // offset 12
        uint32_t mcaIpidHi = mcaPtr->McaErrorInfo[i]
                                 .DumpData[mcaIpidHiOffset / 4]; // offset 0x2C
        uint32_t mcaIpidLo =
            mcaPtr->McaErrorInfo[i]
                .DumpData[(mcaIpidHiOffset - 4) / 4]; // offset 0x28

        if (mcaStatusHi & (1 << 29))
        {
            uncorrectableError = true;
        }

        decodeIpidForCore(socNum, mcaIpidHi, mcaIpidLo, errorCores);
    }

    updatePerCoreErrorCounts(socNum, uncorrectableError, errorCores);
}

void Manager::decodeIpidForCore(uint8_t socNum, uint32_t mcaIpidHi,
                                uint32_t mcaIpidLo,
                                std::set<size_t>& errorCores)
{
    // Decode IPID to identify the logical core for per-core
    // error counting. MCA_IPID 64-bit register layout:
    //   [63:48] = mca_type, [47:44] = instance_id_hi,
    //   [43:32] = hardware_id, [31:0] = instance_id
    uint16_t ipidHwId = mcaIpidHi & 0xFFF;
    uint8_t instanceIdHi = (mcaIpidHi >> 12) & 0xF;
    uint16_t ipidMcaType = (mcaIpidHi >> 16) & 0xFFFF;
    lg2::info(
        "Socket {SOCKET}: Decoded IPID - HW ID: {HWID}, MCA Type: {MCATYPE}, "
        "Instance ID Hi: {INSTHI}, Instance ID Lo: {INSTLO}",
        "SOCKET", socNum, "HWID", lg2::hex, ipidHwId, "MCATYPE", lg2::hex,
        ipidMcaType, "INSTHI", instanceIdHi, "INSTLO", lg2::hex, mcaIpidLo);

    if (ipidHwId == coreMcaHardwareId)
    {
        switch (ipidMcaType)
        {
            case 0x0: // LS
            case 0x1: // IF
            case 0x2: // L2
            case 0x3: // DE
            case 0x5: // EX
            case 0x6: // FP
            {
                uint32_t instanceId = mcaIpidLo;
                uint8_t ccdNum = (instanceIdHi << 4) |
                                 ((instanceId >> 24) & 0xF);
                uint8_t coreNum = (instanceId >> 17) & 0x1F;
                size_t logicalCore =
                    static_cast<size_t>(ccdNum) * coresPerCcd + coreNum;
                if (logicalCore < maxCoreIndex)
                {
                    errorCores.insert(logicalCore);
                    lg2::info(
                        "Socket {SOCKET}: Per-core CPU MCA identified at logical core {CORE}",
                        "SOCKET", socNum, "CORE", logicalCore);
                }
                else
                {
                    lg2::info(
                        "Socket {SOCKET}: Decoded logical core {CORE} out of range; skipping per-core CPU accounting",
                        "SOCKET", socNum, "CORE", logicalCore);
                }
                break;
            }
            default:
                lg2::debug(
                    "Socket {SOCKET}: MCA type {MCATYPE} does not map to per-core CPU accounting",
                    "SOCKET", socNum, "MCATYPE", lg2::hex, ipidMcaType);
                break;
        }
    }
    else
    {
        lg2::debug(
            "Socket {SOCKET}: IPID HW ID {HWID} is not a core MCA bank; using Other error accounting path",
            "SOCKET", socNum, "HWID", lg2::hex, ipidHwId);
    }
}

bool Manager::harvestMcaValidityCheck(uint8_t info,
                                      struct ras_df_err_chk* errorCheck)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;
    uint16_t retries = 0;
    bool mcaValidityCheck = true;
    uint8_t mcaDebugLogId = 32;

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* apmlRetryCount = std::get_if<int64_t>(&apmlRetry);

    while (ret != OOB_SUCCESS)
    {
        retries++;

        ret = read_ras_df_err_validity_check(info, mcaDebugLogId, errorCheck);

        if (retries > *apmlRetryCount)
        {
            lg2::error(
                "Socket {SOCK}: Failed to get MCA debug log ID with valid status",
                "SOCK", info);
            break;
        }

        if ((errorCheck->df_block_instances == 0) ||
            (errorCheck->df_block_instances > maxMcaBanks))
        {
            lg2::error("Socket {SOCKET}: Invalid MCA bank validity status. "
                       "Retry Count: {RETRY_COUNT}",
                       "SOCKET", info, "RETRY_COUNT", retries);
            ret = OOB_MAILBOX_CMD_UNKNOWN;
            sleep(1);
            continue;
        }
    }

    if ((errorCheck->df_block_instances <= 0) ||
        (errorCheck->df_block_instances > maxMcaBanks))
    {
        mcaValidityCheck = false;
    }

    return mcaValidityCheck;
}

void Manager::harvestControlPlaneError(uint8_t socNum)
{
    // The re-architected BreakEvent flow applies to newer platforms
    // (family > 1Ah). Legacy platforms keep reporting the raw Mp0OutBndMsg
    // bytes.
    if (legacyPlatform)
    {
        harvestMp0OutBndMsg(socNum);
        configMgr.incrementNoncorrectableOtherError(socNum);
        return;
    }

    struct ras_df_err_chk errorCheck = {};

    // The notice only says the error is logged in MCA. Log it for
    // diagnosis; the bank itself is read below.
    std::array<uint32_t, mp0OutBndMsgLen> notice{};
    if (readMp0OutBndMsg(socNum, notice) != 0)
    {
        logMp0OutBndMsg(socNum, notice);
    }

    // The firmware holds the reset for a while so the BMC can read the MCA
    // bank over APML. Read it before any recovery action is triggered.
    contextType = crashdump;
    if (harvestMcaValidityCheck(socNum, &errorCheck))
    {
        lg2::info("Socket {SOC}: Control plane error logged in MCA. "
                  "Harvesting MCA banks",
                  "SOC", socNum);
        // Updates the per-core / other error counts.
        harvestMcaDataBanks(socNum, errorCheck);
        return;
    }

    lg2::error("Socket {SOC}: No valid MCA bank found for the control plane "
               "error. Falling back to the Mp0OutBndMsg record",
               "SOC", socNum);
    // Reuse the notice read above instead of reading the registers again.
    harvestMp0OutBndMsg(socNum, &notice);
    configMgr.incrementNoncorrectableOtherError(socNum);
}

bool Manager::markSocketAlertProcessed(uint8_t socNum)
{
    size_t logicalIdx = 0;

    if (!toLogicalIndex(socNum, logicalIdx))
    {
        lg2::error("RAS alert reported for socket P{SOC}, which is not part "
                   "of the configured topology [{TOPOLOGY}]. The event cannot "
                   "be attributed to a CPER section.",
                   "SOC", socNum, "TOPOLOGY", socketTopologyStr());
        return false;
    }

    const bool firstOfEvent =
        !std::any_of(cpuAlertProcessed.begin(), cpuAlertProcessed.end(),
                     [](bool processed) { return processed; });

    cpuAlertProcessed[logicalIdx] = true;

    if (firstOfEvent && cpuCount > 1)
    {
        alertCompletionTimer = std::make_unique<boost::asio::steady_timer>(
            io, std::chrono::seconds(alertCompletionTimeoutSec));

        alertCompletionTimer->async_wait(
            [this](const boost::system::error_code& ec) {
                if (ec)
                {
                    return;
                }
                onAlertCompletionTimeout();
            });
    }

    return true;
}

void Manager::resetAlertCompletionState()
{
    if (alertCompletionTimer != nullptr)
    {
        alertCompletionTimer->cancel();
        alertCompletionTimer = nullptr;
    }

    cpuAlertProcessed.assign(cpuCount, false);
}

void Manager::onAlertCompletionTimeout()
{
    std::unique_lock lock(harvestMutex);

    std::string pending;
    for (size_t i = 0; i < cpuCount; i++)
    {
        if (!cpuAlertProcessed[i])
        {
            if (!pending.empty())
            {
                pending += ", ";
            }
            pending += "P" + std::to_string(socIndex[i]);
        }
    }

    if (pending.empty())
    {
        return;
    }

    lg2::error("RAS event incomplete after {TIMEOUT}s: no notification from "
               "socket(s) [{PENDING}] of the configured topology "
               "[{TOPOLOGY}]. Discarding the partial record.",
               "TIMEOUT", alertCompletionTimeoutSec, "PENDING", pending,
               "TOPOLOGY", socketTopologyStr());

    cleanupFatalCperRecord();
    resetAlertCompletionState();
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

void Manager::mergeAutonomousTraceData(const std::string& fullPath)
{
    std::string tracePropName = (node == secondNodeId)
                                    ? "AutonomousSecondNodeFilePath"
                                    : "AutonomousFilePath";
    lg2::info("Current CPER file created: {FILE}", "FILE", fullPath);
    lg2::info("Attempting to merge autonomous MP trace data from "
              "amd-traces service using property: {PROP} for node {NODE}",
              "PROP", tracePropName, "NODE", node);
    // Merge autonomous MP trace data from amd-traces service.
    // amd-traces sets tracePropName property to "PENDING" at start,
    // then to the file path on success or "" on error.
    //
    // Strategy:
    //   1. Pre-check the property <E2><80><94> if amd-traces already finished
    //      successfully, merge immediately without waiting.
    //   2. If "PENDING" or "" (still working or not started yet),
    //      fall through to signal-based wait.
    //   3. Wait for signal-based wait to complete or timeout.
    //   4. Merge the file if successful, log error if empty.
    //   5. Log timeout if wait timed out.
    sdbusplus::bus::bus traceBus = sdbusplus::bus::new_default();
    std::string autonomousFile;
    bool merged = false;

    // --- Step 1: Pre-check property value ---
    try
    {
        autonomousFile = amd::ras::util::getProperty<std::string>(
            traceBus, "com.amd.Traces", "/com/amd/Traces",
            "com.amd.Traces.Tbai", tracePropName.c_str());
    }
    catch (const std::exception& e)
    {
        lg2::error("Failed to read {PROP} "
                   "property: {ERR}",
                   "PROP", tracePropName, "ERR", e.what());
    }

    if (!autonomousFile.empty() && autonomousFile != "PENDING")
    {
        lg2::info("{PROP} already available: "
                  "{FILE}, merging directly",
                  "PROP", tracePropName, "FILE", autonomousFile);
        amd::ras::util::cper::mergeFile(autonomousFile, fullPath);
        merged = true;
    }

    // --- Step 2: Signal-based wait (if not already merged) ---
    if (!merged)
    {
        lg2::info("{PROP} is '{VAL}', "
                  "waiting for signal...",
                  "PROP", tracePropName, "VAL", autonomousFile);

        constexpr int maxTimeoutSec = 120;
        constexpr int pollIntervalSec = 2;
        bool signalReceived = false;
        autonomousFile.clear();

        auto propMatch = sdbusplus::bus::match::match(
            traceBus,
            "type='signal',member='PropertiesChanged',"
            "interface='org.freedesktop.DBus.Properties',"
            "path='/com/amd/Traces',"
            "arg0='com.amd.Traces.Tbai'",
            [&autonomousFile, &signalReceived,
             &tracePropName](sdbusplus::message::message& msg) {
                std::string intfName;
                std::map<std::string, std::variant<std::string>> changedProps;
                try
                {
                    msg.read(intfName, changedProps);
                }
                catch (const std::exception& e)
                {
                    lg2::error("Failed to read "
                               "PropertiesChanged signal: "
                               "{ERR}",
                               "ERR", e.what());
                    return;
                }

                auto it = changedProps.find(tracePropName);
                if (it != changedProps.end())
                {
                    auto* val = std::get_if<std::string>(&(it->second));
                    if (val && *val != "PENDING")
                    {
                        autonomousFile = *val;
                        signalReceived = true;
                    }
                }
            });

        int elapsed = 0;
        while (!signalReceived && elapsed < maxTimeoutSec)
        {
            traceBus.process_discard();
            traceBus.wait(static_cast<uint64_t>(pollIntervalSec) * 1000000ULL);
            elapsed += pollIntervalSec;
            if (!signalReceived)
            {
                lg2::debug("Waiting for {PROP} "
                           "signal... ({SEC}s / {MAX}s)",
                           "PROP", tracePropName, "SEC", elapsed, "MAX",
                           maxTimeoutSec);
            }
        }

        if (signalReceived && !autonomousFile.empty())
        {
            lg2::info("Merging autonomous trace file: "
                      "{FILE}",
                      "FILE", autonomousFile);
            amd::ras::util::cper::mergeFile(autonomousFile, fullPath);
        }
        else if (signalReceived && autonomousFile.empty())
        {
            lg2::warning("amd-traces reported error "
                         "({PROP} is empty), "
                         "skipping merge",
                         "PROP", tracePropName);
        }
        else
        {
            lg2::warning("Timed out waiting for "
                         "{PROP} after {SEC}s, "
                         "skipping merge",
                         "PROP", tracePropName, "SEC", maxTimeoutSec);
        }
    }
}

bool Manager::ignoreRasAlertWhileHostOff(uint8_t socNum)
{
    if (isHostPoweredOn())
    {
        return false;
    }

    lg2::info("Host is powered off. Ignoring RAS alert from SOC {SOC}. "
              "Harvested data would not be valid",
              "SOC", socNum);
    return true;
}

bool Manager::decodeInterrupt(uint8_t socNum, uint32_t src)
{
    std::unique_lock lock(harvestMutex);
    struct ras_df_err_chk errorCheck;
    bool fchHangError = false;
    bool resetReady = false;
    bool runtimeError = false;
    bool nonMcaShutdownError = false;
    cpuAlertProcessed.resize(cpuCount, false);

    lg2::info(
        "The UEVENT alert signaled for RAS error SOC: {SOC}. Source: {SRC}",
        "SOC", socNum, "SRC", lg2::hex, src);

    // Power-off and a fatal RAS alert can arrive together. The host-off
    // signal is delivered a few milliseconds first. Harvest after the host
    // is off reads invalid MCA data, so drop the alert.
    if (ignoreRasAlertWhileHostOff(socNum))
    {
        return true;
    }

    // Once a reset-driving RAS error has been detected on this socket, the
    // system is expected to be reset based on policy. Ignore any further RAS
    // error alerts from that same socket until the host is rebooted.
    if (resetDrivingErrorReceived.size() != cpuCount)
    {
        resetDrivingErrorReceived.resize(cpuCount, false);
    }

    auto socketIt = std::find(socIndex.begin(), socIndex.end(),
                              static_cast<size_t>(socNum));
    if (socketIt == socIndex.end())
    {
        lg2::error("Failed to map SOC {SOC} to a configured socket", "SOC",
                   socNum);
    }
    else
    {
        size_t socketIndex = std::distance(socIndex.begin(), socketIt);
        if (resetDrivingErrorReceived[socketIndex] == true)
        {
            lg2::info(
                "Reset-driving RAS error already latched for SOC {SOC}. "
                "Ignoring RAS error alert from the same socket until host "
                "reboot",
                "SOC", socNum);
            return true;
        }
    }

    if ((src & 0xFF) == 0)
    {
        lg2::debug("Nothing to Harvest. Not RAS Error");
        return true;
    }

    if (src & cfError)
    {
        if (src & sysMgmtCtrlErr)
        {
            /*if RasStatus[reset_ctrl_err] is set in any of the
              processors, proceed to cold reset, regardless of the
              status of the other P
            */

            std::string rasErrMsg =
                "Fatal error detected in the control fabric. "
                "BMC may trigger a reset based on policy set. ";

            sd_journal_send("MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i",
                            LOG_ERR, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            rasErrMsg.c_str(), NULL);

            /* RasStatus[reset_ctrl_err] is set: the system will be reset
               based on policy, so stop runtime error polling. */
            deactivateRuntimeErrorPolling();

            /* Latch the reset-driving error for this socket so subsequent RAS
               error alerts from the same socket are ignored until the host is
               rebooted. */
            if (socketIt != socIndex.end())
            {
                size_t socketIndex = std::distance(socIndex.begin(), socketIt);
                resetDrivingErrorReceived[socketIndex] = true;
            }

            harvestControlPlaneError(socNum);
            cpuAlertProcessed.assign(cpuCount, true);
        }
        else if (src & resetHangErr)
        {
            handleFchError(socNum);
            fchHangError = true;
        }
    }
    else
    {
        if (src & fatalError)
        {
            std::string rasErrMsg;

            if (src & shutdownError)
            {
                rasErrMsg =
                    "MCA CPU shutdown error detected."
                    "System may reset after harvesting MCA data based on policy set.";

                contextType = shutdown;
            }
            else
            {
                rasErrMsg = "RAS FATAL Error detected. "
                            "System may reset after harvesting "
                            "MCA data based on policy set. ";
                contextType = crashdump;
            }

            sd_journal_send("MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i",
                            LOG_ERR, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            rasErrMsg.c_str(), NULL);

            // Fatal errors are also reset-driving for this socket, so ignore
            // later RAS alerts from the same socket until the host is rebooted.
            if (socketIt != socIndex.end())
            {
                size_t socketIndex = std::distance(socIndex.begin(), socketIt);
                resetDrivingErrorReceived[socketIndex] = true;
            }

            if (false == harvestMcaValidityCheck(socNum, &errorCheck))
            {
                lg2::info(
                    "No valid mca banks found. Harvesting additional debug log ID dumps");
            }
            harvestMcaDataBanks(socNum, errorCheck);
        }
        else if (src & shutdownError)
        {
            std::string rasErrMsg =
                "Non MCA Shutdown error detected in the system";

            sd_journal_send("MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i",
                            LOG_ERR, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            rasErrMsg.c_str(), NULL);

            nonMcaShutdownError = true;
            configMgr.incrementNoncorrectableOtherError(socNum);
        }
        else
        {
            if (src & mcaErrOverflow)
            {
                runTimeErrorInfoCheck(mcaErr, interruptMode);

                std::string mcaErrOverflowMsg =
                    "MCA runtime error counter overflow occured";

                sd_journal_send(
                    "MESSAGE=%s", mcaErrOverflowMsg.c_str(), "PRIORITY=%i",
                    LOG_ERR, "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                    "REDFISH_MESSAGE_ARGS=%s", mcaErrOverflowMsg.c_str(), NULL);

                runtimeError = true;
                uint64_t thresholdCount = configMgr.getThresholdCount(
                    "McaErrThresholdEnable", "McaErrThresholdCount");
                configMgr.incrementCorrectableOtherError(socNum,
                                                         thresholdCount);
            }
            if (src & dramCeccErrOverflow)
            {
                runTimeErrorInfoCheck(dramCeccErr, interruptMode);

                std::string dramErrOverlowMsg =
                    "DRAM CECC runtime error counter overflow occured";

                sd_journal_send(
                    "MESSAGE=%s", dramErrOverlowMsg.c_str(), "PRIORITY=%i",
                    LOG_ERR, "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                    "REDFISH_MESSAGE_ARGS=%s", dramErrOverlowMsg.c_str(), NULL);

                uint64_t thresholdCount = configMgr.getThresholdCount(
                    "DramCeccErrThresholdEnable", "DramCeccErrThresholdCount");
                configMgr.incrementCorrectableOtherError(socNum,
                                                         thresholdCount);
                runtimeError = true;
            }
            if (src & pcieErrOverflow)
            {
                runTimeErrorInfoCheck(pcieErr, interruptMode);

                std::string pcieErrOverlowMsg =
                    "PCIE runtime error counter overflow occured";

                sd_journal_send(
                    "MESSAGE=%s", pcieErrOverlowMsg.c_str(), "PRIORITY=%i",
                    LOG_ERR, "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                    "REDFISH_MESSAGE_ARGS=%s", pcieErrOverlowMsg.c_str(), NULL);

                runtimeError = true;
                uint64_t thresholdCount = configMgr.getThresholdCount(
                    "PcieErrThresholdEnable", "PcieErrThresholdCount");
                configMgr.incrementCorrectableOtherError(socNum,
                                                         thresholdCount);
            }
            if (src & x86ExceptionBit)
            {
                std::string x86ErrMsg =
                    "x86 exception detected (e.g. segmentation fault). "
                    "Harvesting core debug dump traces.";

                sd_journal_send(
                    "MESSAGE=%s", x86ErrMsg.c_str(), "PRIORITY=%i", LOG_INFO,
                    "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                    "REDFISH_MESSAGE_ARGS=%s", x86ErrMsg.c_str(), NULL);

                harvestX86ExceptionData(socNum);
                configMgr.incrementCorrectableOtherError(socNum, 1);
                runtimeError = true;
            }
        }
    }
    configMgr.updateErrorCountDbus();
    configMgr.saveErrorCounts();

    if (!markSocketAlertProcessed(socNum))
    {
        return false;
    }

    if (fchHangError == true || runtimeError == true ||
        nonMcaShutdownError == true)
    {
        return true;
    }
    if (checkIfCPUAlertsProcessed() == true)
    {
        resetReady = true;
    }
    if (resetReady == true)
    {
        amd::ras::util::cper::createFile(rcd, fatalErr, fatalSectionCount(),
                                         errCount, node);
        if (src & fatalError)
        {
            std::string currentCperFile =
                amd::ras::util::cper::findCperFilename(errCount, node);
            std::string fullPath = RAS_DIR + currentCperFile;
            mergeAutonomousTraceData(fullPath);
        }
        amd::ras::util::cper::exportToDBus(errCount, rcd->Header.TimeStamp,
                                           objectServer, systemBus, node);
        amd::ras::util::cper::updateIndexFile(errCount, node);

        bool recoveryAction = true;

        amd::ras::config::Manager::AttributeValue aifsArmed =
            configMgr.getAttribute("AifsArmed");
        bool* aifsArmedFlag = std::get_if<bool>(&aifsArmed);

        amd::ras::config::Manager::AttributeValue configSigId =
            configMgr.getAttribute("AifsSignatureIdList");
        std::map<std::string, std::string>* configSigIdList =
            std::get_if<std::map<std::string, std::string>>(&configSigId);

        if ((*aifsArmedFlag == true) &&
            (amd::ras::util::cper::checkSignatureIdMatch(configSigIdList, rcd,
                                                         cpuCount) == true))
        {
            lg2::info("AIFS armed for the system");

            std::ifstream inputFile("/home/root/bmcweb_persistent_data.json");

            /*Check if there is any active subscriptions for
              the local AIFS flow*/
            if (inputFile.is_open())
            {
                nlohmann::json jsonData;
                if (inputFile.peek() != std::ifstream::traits_type::eof())
                {
                    inputFile >> jsonData;
                }

                if (jsonData.find("subscriptions") != jsonData.end())
                {
                    lg2::info("Subscriptions found");
                    const auto& subscriptionsArray = jsonData["subscriptions"];
                    if (subscriptionsArray.is_array())
                    {
                        for (const auto& subscription : subscriptionsArray)
                        {
                            const auto& messageIds = subscription["MessageIds"];
                            if (messageIds.is_array())
                            {
                                bool messageIdFound = std::any_of(
                                    messageIds.begin(), messageIds.end(),
                                    [](const std::string& messageId) {
                                        return messageId ==
                                               "OpenBMC.AmdAifsFailureMatch";
                                    });
                                if (messageIdFound)
                                {
                                    recoveryAction = false;

                                    struct ras_override_delay dataIn = {0, 0,
                                                                        0};
                                    bool ackResp;
                                    dataIn.stop_delay_counter = 1;
                                    oob_status_t ret;

                                    amd::ras::config::Manager::AttributeValue
                                        disableResetCounter = configMgr.getAttribute(
                                            "DisableAifsResetOnSyncfloodCounter");
                                    bool* disableResetCntr =
                                        std::get_if<bool>(&disableResetCounter);

                                    if (*disableResetCntr == true)
                                    {
                                        lg2::info(
                                            "Disable Aifs Delay Reset on Syncflood counter is true. Sending Delay Reset on Syncflood override APML command");
                                        ret =
                                            override_delay_reset_on_sync_flood(
                                                socNum, dataIn, &ackResp);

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

                                    sd_journal_send(
                                        "PRIORITY=%i", LOG_INFO,
                                        "REDFISH_MESSAGE_ID=%s",
                                        "OpenBMC.0.1.AmdAifsFailureMatch",
                                        NULL);

                                    break;
                                }
                            }
                        }
                    }
                }
                inputFile.close();
            }

            amd::ras::util::unbindApml(node);
        }
        if (recoveryAction == true)
        {
            executeRecoveryAction(static_cast<uint8_t>(src), socNum);
        }

        cleanupFatalCperRecord();

        resetAlertCompletionState();
    }

    return true;
}

bool Manager::decodeInterrupt(uint8_t socNum)
{
    std::unique_lock lock(harvestMutex);
    struct ras_df_err_chk errorCheck;
    uint8_t buf;
    bool fchHangError = false;
    bool resetReady = false;
    bool runtimeError = false;
    bool nonMcaShutdownError = false;
    cpuAlertProcessed.resize(cpuCount, false);

    // Power-off and a fatal RAS alert can arrive together. The host-off
    // signal is delivered a few milliseconds first. Harvest after the host
    // is off reads invalid MCA data, so drop the alert before any SBRMI
    // access.
    if (ignoreRasAlertWhileHostOff(socNum))
    {
        return true;
    }

    // Once a reset-driving RAS error has been detected on this socket, the
    // system is expected to be reset based on policy. Ignore any further RAS
    // error alerts from that same socket until the host is rebooted.
    if (resetDrivingErrorReceived.size() != cpuCount)
    {
        resetDrivingErrorReceived.resize(cpuCount, false);
    }

    auto socketIt = std::find(socIndex.begin(), socIndex.end(),
                              static_cast<size_t>(socNum));
    if (socketIt == socIndex.end())
    {
        lg2::error("Failed to map SOC {SOC} to a configured socket", "SOC",
                   socNum);
    }
    else
    {
        size_t socketIndex = std::distance(socIndex.begin(), socketIt);
        if (resetDrivingErrorReceived[socketIndex] == true)
        {
            lg2::info(
                "Reset-driving RAS error already latched for SOC {SOC}. "
                "Ignoring RAS error alert from the same socket until host "
                "reboot",
                "SOC", socNum);
            return true;
        }
    }

    if (read_sbrmi_status(socNum, &buf) == OOB_SUCCESS)
    {
        lg2::debug("Socket {SOC}: Read status register. Value: 0x{BUF}", "SOC",
                   socNum, "BUF", lg2::hex, buf);

        // Clear SBRMIx02 bit 3 (SwAsyncAlertSts) to re-arm GPIO alert
        if (buf & 0x08)
        {
            // Register 0x02 is write-one-to-clear, write 0x08 to clear bit 3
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
            std::string err_msg =
                "The APML_ALERT_L is asserted due to MCE error";
            sd_journal_send("MESSAGE=%s", err_msg.c_str(), "PRIORITY=%i",
                            LOG_ERR, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            err_msg.c_str(), NULL);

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
            lg2::error(
                "The GPIO alert signaled is due to a RAS error. SOC: {SOC}, RAS Status Register value: {BUF}",
                "SOC", socNum, "BUF", lg2::hex, buf);

            if (buf & cfError)
            {
                if (buf & sysMgmtCtrlErr)
                {
                    /*if RasStatus[reset_ctrl_err] is set in any of the
                      processors, proceed to cold reset, regardless of the
                      status of the other P
                    */

                    std::string rasErrMsg =
                        "Fatal error detected in the control fabric. "
                        "BMC may trigger a reset based on policy set. ";

                    sd_journal_send(
                        "MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i", LOG_ERR,
                        "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                        "REDFISH_MESSAGE_ARGS=%s", rasErrMsg.c_str(), NULL);

                    /* RasStatus[reset_ctrl_err] is set: the system will be
                       reset based on policy, so stop runtime error polling. */
                    deactivateRuntimeErrorPolling();

                    /* Latch the reset-driving error for this socket so
                       subsequent RAS error alerts from the same socket are
                       ignored until the host is rebooted. */
                    if (socketIt != socIndex.end())
                    {
                        size_t socketIndex =
                            std::distance(socIndex.begin(), socketIt);
                        resetDrivingErrorReceived[socketIndex] = true;
                    }

                    harvestControlPlaneError(socNum);
                    cpuAlertProcessed.assign(cpuCount, true);
                }
                else if (buf & resetHangErr)
                {
                    handleFchError(socNum);
                    fchHangError = true;
                }
            }
            else
            {
                if (buf & fatalError)
                {
                    std::string rasErrMsg;

                    if (buf & shutdownError)
                    {
                        rasErrMsg =
                            "MCA CPU shutdown error detected."
                            "System may reset after harvesting MCA data based on policy set.";

                        contextType = shutdown;
                    }
                    else
                    {
                        rasErrMsg = "RAS FATAL Error detected. "
                                    "System may reset after harvesting "
                                    "MCA data based on policy set. ";

                        contextType = crashdump;
                    }

                    sd_journal_send(
                        "MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i", LOG_ERR,
                        "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                        "REDFISH_MESSAGE_ARGS=%s", rasErrMsg.c_str(), NULL);

                    // Fatal errors are also reset-driving for this socket, so
                    // ignore later RAS alerts from the same socket until the
                    // host is rebooted.
                    if (socketIt != socIndex.end())
                    {
                        size_t socketIndex =
                            std::distance(socIndex.begin(), socketIt);
                        resetDrivingErrorReceived[socketIndex] = true;
                    }

                    if (false == harvestMcaValidityCheck(socNum, &errorCheck))
                    {
                        lg2::info(
                            "No valid mca banks found. Harvesting additional debug log ID dumps");
                    }
                    harvestMcaDataBanks(socNum, errorCheck);
                }
                else if (buf & shutdownError)
                {
                    std::string rasErrMsg =
                        "Non MCA Shutdown error detected in the system";

                    sd_journal_send(
                        "MESSAGE=%s", rasErrMsg.c_str(), "PRIORITY=%i", LOG_ERR,
                        "REDFISH_MESSAGE_ID=%s", "OpenBMC.0.1.CPUError",
                        "REDFISH_MESSAGE_ARGS=%s", rasErrMsg.c_str(), NULL);

                    nonMcaShutdownError = true;
                    configMgr.incrementNoncorrectableOtherError(socNum);
                }
                else
                {
                    if (buf & mcaErrOverflow)
                    {
                        runTimeErrorInfoCheck(mcaErr, interruptMode);

                        std::string mcaErrOverflowMsg =
                            "MCA runtime error counter overflow occured";

                        sd_journal_send(
                            "MESSAGE=%s", mcaErrOverflowMsg.c_str(),
                            "PRIORITY=%i", LOG_ERR, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            mcaErrOverflowMsg.c_str(), NULL);

                        runtimeError = true;
                        uint64_t thresholdCount = configMgr.getThresholdCount(
                            "McaErrThresholdEnable", "McaErrThresholdCount");
                        configMgr.incrementCorrectableOtherError(
                            socNum, thresholdCount);
                    }
                    if (buf & dramCeccErrOverflow)
                    {
                        runTimeErrorInfoCheck(dramCeccErr, interruptMode);

                        std::string dramErrOverlowMsg =
                            "DRAM CECC runtime error counter overflow occured";

                        sd_journal_send(
                            "MESSAGE=%s", dramErrOverlowMsg.c_str(),
                            "PRIORITY=%i", LOG_ERR, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            dramErrOverlowMsg.c_str(), NULL);
                        uint64_t thresholdCount = configMgr.getThresholdCount(
                            "DramCeccErrThresholdEnable",
                            "DramCeccErrThresholdCount");
                        configMgr.incrementCorrectableOtherError(
                            socNum, thresholdCount);
                        runtimeError = true;
                    }
                    if (buf & pcieErrOverflow)
                    {
                        runTimeErrorInfoCheck(pcieErr, interruptMode);

                        std::string pcieErrOverlowMsg =
                            "PCIE runtime error counter overflow occured";

                        sd_journal_send(
                            "MESSAGE=%s", pcieErrOverlowMsg.c_str(),
                            "PRIORITY=%i", LOG_ERR, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            pcieErrOverlowMsg.c_str(), NULL);

                        runtimeError = true;
                        uint64_t thresholdCount = configMgr.getThresholdCount(
                            "PcieErrThresholdEnable", "PcieErrThresholdCount");
                        configMgr.incrementCorrectableOtherError(
                            socNum, thresholdCount);
                    }
                    if (buf & x86ExceptionBit)
                    {
                        std::string x86ErrMsg =
                            "x86 exception detected (e.g. segmentation fault)."
                            " Harvesting core debug dump traces.";

                        sd_journal_send(
                            "MESSAGE=%s", x86ErrMsg.c_str(), "PRIORITY=%i",
                            LOG_INFO, "REDFISH_MESSAGE_ID=%s",
                            "OpenBMC.0.1.CPUError", "REDFISH_MESSAGE_ARGS=%s",
                            x86ErrMsg.c_str(), NULL);
                        // Adding a one second sleep to increase the window time
                        // for core exception for both IODs.
                        sleep(1);

                        harvestX86ExceptionData(socNum);
                        configMgr.incrementCorrectableOtherError(socNum, 1);
                        runtimeError = true;
                    }
                }
            }
            configMgr.updateErrorCountDbus();
            configMgr.saveErrorCounts();

            if (!markSocketAlertProcessed(socNum))
            {
                return false;
            }

            // Clear RAS status register
            // 0x4c is a SB-RMI register acting as write to clear
            // check PPR to determine whether potential bug in PPR or in
            // implementation of SMU?

            writeOobRegister(socNum, 0x4C, buf);

            if (fchHangError == true || runtimeError == true ||
                nonMcaShutdownError == true)
            {
                return true;
            }
            if (checkIfCPUAlertsProcessed() == true)
            {
                resetReady = true;
            }
            if (resetReady == true)
            {
                amd::ras::util::cper::createFile(
                    rcd, fatalErr, fatalSectionCount(), errCount, node);

                amd::ras::util::cper::exportToDBus(
                    errCount, rcd->Header.TimeStamp, objectServer, systemBus,
                    node);
                amd::ras::util::cper::updateIndexFile(errCount, node);

                bool recoveryAction = true;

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
                         configSigIdList, rcd, cpuCount) == true))
                {
                    lg2::info("AIFS armed for the system");

                    std::ifstream inputFile(
                        "/home/root/bmcweb_persistent_data.json");

                    /*Check if there is any active subscriptions for
                      the local AIFS flow*/
                    if (inputFile.is_open())
                    {
                        nlohmann::json jsonData;
                        if (inputFile.peek() !=
                            std::ifstream::traits_type::eof())
                        {
                            inputFile >> jsonData;
                        }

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
                                                       "OpenBMC.AmdAifsFailureMatch";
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

                                            sd_journal_send(
                                                "PRIORITY=%i", LOG_INFO,
                                                "REDFISH_MESSAGE_ID=%s",
                                                "OpenBMC.0.1.AmdAifsFailureMatch",
                                                NULL);

                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        inputFile.close();
                    }

                    amd::ras::util::unbindApml(node);
                }
                if (recoveryAction == true)
                {
                    executeRecoveryAction(buf, socNum);
                }

                cleanupFatalCperRecord();

                resetAlertCompletionState();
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

        while (*retryCount > 0)
        {
            --(*retryCount);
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

        getOobRegisters(&oob_config);

        /* Core MCA Error Reporting Enable */
        oob_config.core_mca_err_reporting_en = 1;
        oob_config.mca_oob_misc0_ec_enable = 1;

        ret = setRasOobConfig(oob_config);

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
        th.err_type = 3; /*0b11 = MCA UMC error type*/

        amd::ras::config::Manager::AttributeValue mcaUmcErrThresholdCount =
            configMgr.getAttribute("McaUmcErrThresholdCnt");

        int64_t* mcaUmcErrThresholdCnt =
            std::get_if<int64_t>(&mcaUmcErrThresholdCount);

        th.err_count_th = *mcaUmcErrThresholdCnt;
        th.max_intrupt_rate = 1;

        struct oob_config_d_in oob_config;

        memset(&oob_config, 0, sizeof(oob_config));

        getOobRegisters(&oob_config);

        /* Core MCA Error Reporting Enable */
        oob_config.core_mca_err_reporting_en = 1;
        oob_config.mca_oob_misc0_ec_enable = 1;

        ret = setRasOobConfig(oob_config);

        if (ret == OOB_SUCCESS)
        {
            lg2::info("Setting MCA UMC error threshold");
            ret = setRasErrThreshold(th);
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

        getOobRegisters(&oob_config);

        oob_config.dram_cecc_oob_ec_mode = 1;
        oob_config.mca_oob_misc0_ec_enable = 1;

        ret = setRasOobConfig(oob_config);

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

    lg2::info("runTimeErrorPolling: Setting MCA and DRAM OOB Config");

    ret = setMcaOobConfig();

    /*setMcaOobConfig is not supported for Genoa platform.
      Enable run time error polling only if SetMcaOobConfig command
      is supported for the platform*/
    if (ret != OOB_MAILBOX_CMD_UNKNOWN)
    {
        lg2::info("runTimeErrorPolling: Setting PCIE OOB Config");

        ret = setPcieOobConfig();

        if (ret != OOB_SUCCESS)
        {
            lg2::error("Failed to set PCIe OOB config during runtime error "
                       "polling init. Error code: {ERR}",
                       "ERR", ret);
        }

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
        ret = setPcieErrThreshold();

        if (ret != OOB_SUCCESS)
        {
            lg2::error("Failed to set PCIe error reporting threshold. "
                       "Error code: {ERR}",
                       "ERR", ret);
        }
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
            (dataOut >> PCIE_ERR_REPORT_EN & 1);
        oob_config->dram_cecc_oob_ec_mode =
            (dataOut >> DRAM_CECC_OOB_EC_MODE & TRIBBLE_BITS);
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
        oob_config.core_mca_err_reporting_en = 1;
        oob_config.dram_cecc_oob_ec_mode = 1; /*Enabled in No leak mode*/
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

    if (ret != OOB_SUCCESS)
    {
        lg2::error("Failed to get RAS OOB config for PCIe OOB register setup. "
                   "Error code: {ERR}",
                   "ERR", ret);
        return ret;
    }

    oob_config.pcie_err_reporting_en = 1;
    oob_config.core_mca_err_reporting_en = 1;

    ret = setRasOobConfig(oob_config);

    if (ret != OOB_SUCCESS)
    {
        lg2::error("Failed to set PCIe OOB registers. Error code: {ERR}", "ERR",
                   ret);
    }

    return ret;
}

oob_status_t Manager::setPcieOobConfig()
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    amd::ras::config::Manager::AttributeValue PcieAerPolling =
        configMgr.getAttribute("PcieAerPollingEn");
    bool* PcieAerPollingEn = std::get_if<bool>(&PcieAerPolling);

    if (*PcieAerPollingEn == true)
    {
        ret = setPcieOobRegisters();

        if (ret != OOB_SUCCESS)
        {
            lg2::error("Failed to set PCIe OOB config. Error code: {ERR}",
                       "ERR", ret);
        }
    }
    return ret;
}

oob_status_t Manager::setRasErrThreshold(struct run_time_threshold th)
{
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    for (size_t i = 0; i < cpuCount; i++)
    {
        amd::ras::config::Manager::AttributeValue apmlRetry =
            configMgr.getAttribute("ApmlRetries");
        int64_t* retryCount = std::get_if<int64_t>(&apmlRetry);

        while (*retryCount > 0)
        {
            --(*retryCount);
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
        ret = setPcieOobRegisters();

        if (ret != OOB_SUCCESS)
        {
            lg2::error("Failed to set PCIe OOB registers for threshold config. "
                       "Error code: {ERR}",
                       "ERR", ret);
            return ret;
        }

        th.err_type = 2; /*00 = PCIE error type*/

        amd::ras::config::Manager::AttributeValue pcieAerErrThresholdCount =
            configMgr.getAttribute("PcieAerErrThresholdCnt");
        int64_t* pcieAerErrThresholdCnt =
            std::get_if<int64_t>(&pcieAerErrThresholdCount);

        th.err_count_th = *pcieAerErrThresholdCnt;
        th.max_intrupt_rate = 1;

        lg2::info("Setting PCIE error threshold");

        ret = setRasErrThreshold(th);

        if (ret != OOB_SUCCESS)
        {
            lg2::error("Failed to set PCIe error threshold. "
                       "Error code: {ERR}",
                       "ERR", ret);
        }
    }
    return ret;
}

template <typename PtrType>
void Manager::dumpProcErrorSection(
    const std::shared_ptr<PtrType>& data, uint8_t socNum,
    struct ras_rt_valid_err_inst inst, uint8_t category, uint16_t section,
    uint32_t* Severity, uint64_t* CheckInfo)
{
    constexpr size_t mcaConfigLoOffset = 0x20;
    constexpr uint32_t mcaFruTextInMcaBit = 9;
    uint16_t n = 0;
    struct run_time_err_d_in_ext dataIn;
    uint32_t dataOut = 0;
    uint64_t mcaStatusRegister = 0;
    uint32_t rootErrStatus = 0;
    uint32_t offset, baseOffset;
    oob_status_t ret;

    uint32_t mcaPspSynd1Lo = 0;
    uint32_t mcaPspSynd1Hi = 0;
    uint32_t mcaPspSynd2Lo = 0;
    uint32_t mcaPspSynd2Hi = 0;
    uint32_t mcaIpidHi = 0;
    uint32_t mcaConfigLo = 0;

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
        mcaConfigLo = 0;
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

        for (offset = baseOffset; offset < inst.number_bytes;
             offset = offset + 4)
        {
            memset(&dataIn, 0, sizeof(dataIn));
            memset(&dataOut, 0, sizeof(dataOut));
            dataIn.offset = offset;
            dataIn.category = category;
            dataIn.valid_inst_index = n;

            ret = get_bmc_ras_run_time_error_info_ext(socNum, dataIn, &dataOut);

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

                    ret = get_bmc_ras_run_time_error_info_ext(socNum, dataIn,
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
                    // The first DWORD is AMD custom data (severity) that is
                    // discarded from the standard UEFI PCIe error section.
                    // Keep it out of PcieData even when the read fails.
                    if (dataIn.offset == 0)
                    {
                        rootErrStatus = badData;
                        continue;
                    }
                    // Discarding the custom DWORD shifts the write index, so
                    // guard against overrunning the fixed-size PcieData[]
                    // array (length91 words).
                    if (dumpIndex < length91)
                    {
                        PciePtr->PcieErrorData[section].PcieData[dumpIndex] =
                            badData;
                    }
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

                if (dataIn.offset == mcaIpidHiOffset)
                {
                    mcaIpidHi = dataOut;
                }
                else if (dataIn.offset == mcaConfigLoOffset + baseOffset)
                {
                    mcaConfigLo = dataOut;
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
                if (dataIn.offset == 0)
                {
                    // The first 4 bytes returned by PMFW are AMD custom data
                    // carrying the PCIe error severity. They are not part of
                    // the standard UEFI PCIe error section, so capture them
                    // for the section severity (extracted below) and debug
                    // logging, then discard them from the CPER body.
                    rootErrStatus = dataOut;
                    lg2::info(
                        "Socket {SOCKET}: PCIe Error collected on Root Port "
                        "{ROOTPORT}, PCIe Controller {CONTROLLER}, IOD {IOD}, "
                        "severity {SEVERITY}",
                        "SOCKET", socNum, "ROOTPORT",
                        (dataOut >> amd::ras::util::cper::pcieRootPortShift) &
                            amd::ras::util::cper::severityByteMask,
                        "CONTROLLER",
                        (dataOut >> amd::ras::util::cper::pcieControllerShift) &
                            amd::ras::util::cper::severityByteMask,
                        "IOD",
                        (dataOut >> amd::ras::util::cper::pcieIodShift) &
                            amd::ras::util::cper::severityByteMask,
                        "SEVERITY",
                        dataOut & amd::ras::util::cper::severityByteMask);
                    continue;
                }

                // Discarding the custom DWORD shifts the write index, so guard
                // against overrunning the fixed-size PcieData[] array
                // (length91 words).
                if (dumpIndex < length91)
                {
                    PciePtr->PcieErrorData[section].PcieData[dumpIndex] =
                        dataOut;
                }
            }
            dumpIndex++;

        } // for loop

        if ((category == 0) || (category == 1))
        {
            if ((mcaConfigLo & (1U << mcaFruTextInMcaBit)) != 0)
            {
                amd::ras::util::cper::populateFruStringPspSynd(
                    ProcPtr->SectionDescriptor[section], mcaPspSynd1Lo,
                    mcaPspSynd1Hi, mcaPspSynd2Lo, mcaPspSynd2Hi);

                if (category == 0 && mcaPspSynd1Lo == 0 && mcaPspSynd1Hi == 0 &&
                    mcaPspSynd2Lo == 0 && mcaPspSynd2Hi == 0 &&
                    (mcaIpidHi & 0xFFF) == umcHardwareId)
                {
                    std::strncpy(ProcPtr->SectionDescriptor[section].FruString,
                                 "MemoryError", 19);
                    ProcPtr->SectionDescriptor[section].FruString[19] = '\0';
                }
            }
            else
            {
                if (mcaPspSynd1Lo == 0 && mcaPspSynd1Hi == 0 &&
                    mcaPspSynd2Lo == 0 && mcaPspSynd2Hi == 0)
                {
                    std::memset(ProcPtr->SectionDescriptor[section].FruString,
                                0, 20);
                }
                std::snprintf(
                    ProcPtr->SectionDescriptor[section].FruString,
                    sizeof(ProcPtr->SectionDescriptor[section].FruString),
                    "P%u", socNum);
            }

            CheckInfo[section] = 0;
            CheckInfo[section] |= ((mcaStatusRegister >> 57) & 1ULL) << 19;
            CheckInfo[section] |= ((mcaStatusRegister >> 61) & 1ULL) << 20;
            CheckInfo[section] |= ((mcaStatusRegister >> 62) & 1ULL) << 23;
            CheckInfo[section] |= (5ULL << 16);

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
            // Severity is carried in the AMD custom first DWORD (discarded
            // from the CPER body above). The severity code occupies the low
            // byte of that DWORD, so mask with severityByteMask to extract it.
            Severity[section] = rootErrStatus &
                                amd::ras::util::cper::severityByteMask;
        }
        n++;
        section++;
    }
}

void Manager::harvestDramCeccErrorCounters(struct ras_rt_valid_err_inst inst,
                                           uint8_t socNum)
{
    uint32_t dataOut = 0;
    struct run_time_err_d_in_ext dataIn;
    oob_status_t ret = OOB_MAILBOX_CMD_UNKNOWN;

    amd::ras::config::Manager::AttributeValue apmlRetry =
        configMgr.getAttribute("ApmlRetries");
    int64_t* retryCount = std::get_if<int64_t>(&apmlRetry);

    if (inst.number_of_inst == 0)
    {
        return;
    }

    lg2::info("DRAM CECC valid instances on socket {SOC}: {NUM}, "
              "bytes per instance: {BYTES}",
              "SOC", socNum, "NUM", inst.number_of_inst, "BYTES",
              inst.number_bytes);

    for (uint16_t n = 0; n < inst.number_of_inst; ++n)
    {
        memset(&dataIn, 0, sizeof(dataIn));
        memset(&dataOut, 0, sizeof(dataOut));
        dataIn.valid_inst_index = n;
        dataIn.offset = 0;
        dataIn.category = dramCeccErr;

        ret = get_bmc_ras_run_time_error_info_ext(socNum, dataIn, &dataOut);

        // PMFW rejected the request itself, so retrying cannot succeed.
        if (ret != OOB_SUCCESS && ret != OOB_MAILBOX_INVALID_INPUT_ARGS)
        {
            while (*retryCount > 0)
            {
                memset(&dataIn, 0, sizeof(dataIn));
                memset(&dataOut, 0, sizeof(dataOut));
                dataIn.offset = 0;
                dataIn.category = dramCeccErr;
                dataIn.valid_inst_index = n;

                ret = get_bmc_ras_run_time_error_info_ext(socNum, dataIn,
                                                          &dataOut);
                if (ret == OOB_SUCCESS)
                {
                    break;
                }
                (*retryCount)--;
                sleep(1);
            }
        }

        if (ret != OOB_SUCCESS)
        {
            uint32_t mailboxIn = (static_cast<uint32_t>(n) << 16) |
                                 (static_cast<uint32_t>(dramCeccErr) << 8);
            lg2::error("Failed to read DRAM CECC runtime info for instance "
                       "{INST} on socket {SOC}. RET: {RET}, mailbox input: "
                       "{DIN}, valid instances: {NUM}, bytes: {BYTES}",
                       "INST", n, "SOC", socNum, "RET", static_cast<int>(ret),
                       "DIN", lg2::hex, mailboxIn, "NUM", inst.number_of_inst,
                       "BYTES", inst.number_bytes);
            continue;
        }

        updateDramCeccErrorCount(socNum, dataOut);
    }
}

void Manager::updateDramCeccErrorCount(uint8_t socNum, uint32_t dataOut)
{
    uint16_t dimmErrCount = dataOut & 0xFFFF;
    uint8_t ch_num = (dataOut >> 16) & 0x1F;

    lg2::info("Channel from the APML {CHN}, data {DATA}", "CHN", ch_num, "DATA",
              lg2::hex, dataOut);

    // The UMC to DIMM channel letter mapping is platform specific and comes
    // from the platform configuration (DramCeccChannelMap).
    if (ch_num >= dramCeccChannelMap.size())
    {
        lg2::error("No DRAM channel mapping for UMC {CHN} (map size {SIZE})",
                   "CHN", ch_num, "SIZE", dramCeccChannelMap.size());
        return;
    }
    char channel = dramCeccChannelMap[ch_num];
    if (channel == '\0')
    {
        lg2::error("Empty DRAM channel mapping for UMC {CHN}", "CHN", ch_num);
        return;
    }

    std::string rootErrStatus =
        "P" + std::to_string(socNum) + "_CHANNEL_" + channel;

    // Chip selects 0 and 1 are DIMM0. Chip selects 2 and 3 are DIMM1.
    // This is the DIMM slot # of Table 306 (always 0 at 1DPC, 0/1 at 2DPC).
    uint8_t chip_sel_num = (dataOut >> chipSelNumPos) & 3;
    uint8_t DimmNumber = chip_sel_num >> 1;

    if (DimmNumber)
    {
        rootErrStatus = rootErrStatus + std::to_string(DimmNumber);
    }
    lg2::info("Channel = {DIMM}", "DIMM", rootErrStatus);
    lg2::info("Error count = {COUNT}", "COUNT", dimmErrCount);

    std::string objectPath =
        "/xyz/openbmc_project/inventory/Memory/" + rootErrStatus;

    sdbusplus::bus::bus bus = sdbusplus::bus::new_default();
    uint16_t correctableErrorCount = amd::ras::util::getProperty<uint16_t>(
        bus, "xyz.openbmc_project.PCIe", objectPath.c_str(),
        "xyz.openbmc_project.Inventory.Item.Dimm", "CorrectableErrorCount");

    correctableErrorCount = correctableErrorCount + dimmErrCount;

    boost::asio::io_context io_conn;
    auto conn = std::make_shared<sdbusplus::asio::connection>(io_conn);
    conn->async_method_call(
        [this](boost::system::error_code ec) {
            if (ec)
            {
                sd_journal_print(LOG_ERR,
                                 "Failed to Set Dimm ecc error count \n");
            }
        },
        "xyz.openbmc_project.PCIe", objectPath.c_str(),
        "org.freedesktop.DBus.Properties", "Set",
        "xyz.openbmc_project.Inventory.Item.Dimm", "CorrectableErrorCount",
        std::variant<uint16_t>(correctableErrorCount));
}

} // namespace apml
} // namespace ras
} // namespace amd
