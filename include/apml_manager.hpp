#pragma once

#include "base_manager.hpp"

extern "C"
{
#include "esmi_mailbox.h"
}

#include <boost/asio/steady_timer.hpp>
#include <boost/asio/posix/stream_descriptor.hpp>
#include <gpiod.hpp>
#include <sdbusplus/asio/connection.hpp>

#include <map>
#include <optional>
#include <vector>

namespace amd
{
namespace ras
{
namespace apml
{
/** @brief Manages RAS (Reliability, Availability, and Serviceability)
 * operations for APML.
 *
 *  @details This class is responsible for initializing and configuring RAS
 * operations specific to APML. It inherits from the base `amd::ras::Manager`
 * class and provides additional functionality tailored to APML.
 *
 *  @param[in] manager - Reference to the configuration manager.
 *  @param[in] objectServer - The D-Bus object server.
 *  @param[in] systemBus - Shared pointer to the D-Bus system bus connection.
 *  @param[in] io - Boost ASIO I/O context for asynchronous operations.
 *  @param[in] node - host node number to determine single or multi host.
 */
class Manager : public amd::ras::Manager
{
  public:
    Manager() = delete;
    Manager(const Manager&) = delete;
    Manager& operator=(const Manager&) = delete;
    Manager(Manager&&) = delete;
    Manager& operator=(Manager&&) = delete;
    ~Manager() = default;

    Manager(amd::ras::config::Manager&,
            boost::asio::io_context&, std::string&);

    /** @brief Perform initilization for the error monitoring.
     *
     *  @details It initializes the APML RAS Manager by repeatedly attempting to
     *  get the BMC RAS OOB configuration and setting up platform and watchdog
     *  state monitoring for bios post complete. It also reads CPU IDs,
     *  configures PCIE settings, and clears the SbrmiAlertMask register for
     *  crashdump readiness.
     */
    virtual void init();

    /** @brief Request GPIO events for APML alert handling.
     *
     *  @details This function sets up GPIO event handling for APML alerts. It
     *  requests GPIO events for  alert handling by binding the alert
     * event handler to the specified GPIO line and event. The number of GPIO
     * lines to be monitored is read from the amd_ras_gpio_config.json file
     */

    virtual void configure();

  private:
    size_t whFamilyId;
    std::vector<size_t> whModels;
    uint8_t progId;
    size_t contextType;
    uint64_t recordId;
    size_t watchdogTimerCounter;
    boost::asio::io_context& io;
    std::vector<uint8_t> blockId;
    bool apmlInitialized;
    bool platformInitialized;
    bool runtimeErrPollingSupported;
    /** @brief Latch for control fabric error; ignores alerts until reboot. */
    bool cfErrorReceived;
    /** @brief The ignored alerts of the current latch have been logged. */
    bool cfLatchLogged = false;
    std::vector<bool> cpuAlertProcessed;
    boost::asio::steady_timer* McaErrorPollingEvent;
    boost::asio::steady_timer* DramCeccErrorPollingEvent;
    boost::asio::steady_timer* PcieAerErrorPollingEvent;
    std::mutex harvestMutex;
    std::mutex mcaErrorHarvestMtx;
    std::mutex dramErrorHarvestMtx;
    std::mutex pcieErrorHarvestMtx;
    std::vector<gpiod::line> gpioLines;
    std::shared_ptr<sdbusplus::asio::connection> conn;
    /** @brief Retries a rejected fatal harvest delay override. */
    boost::asio::steady_timer fatalDelayRetryTimer;
    int fatalDelayRetryCount;
    /** @brief Retries the PMFW-dependent initialization while PMFW is not
     *  serving mailbox commands, so the io loop never waits for it. */
    boost::asio::steady_timer platformInitRetryTimer;
    /** @brief Retries the early SBRMI alert unmask. */
    boost::asio::steady_timer unmaskRetryTimer;
    /** @brief Consecutive failed initialization attempts (log throttling). */
    size_t platformInitAttempts = 0;
    /** @brief Consecutive early unmask attempts (log throttling). */
    size_t unmaskAttempts = 0;
    /** @brief The CPUID of every socket was read once PMFW answered. */
    bool cpuIdsRead = false;
    /** @brief Generation of the initialization retry chain. A new request or
     *  the host power-off starts a new generation, so a completed wait that
     *  was already queued when its timer was cancelled does nothing. */
    uint32_t initRetryGeneration = 0;
    /** @brief Generation of the early unmask retry chain (as above). */
    uint32_t unmaskRetryGeneration = 0;

    /** @brief What started the PMFW-dependent initialization. */
    enum class InitTrigger
    {
        serviceStart, // service start: OOB config or processor info answers
        hostOn        // host power-on: the OOB config read answers
    };

    /** @brief ASP boot status registers captured by harvestBreakEvent(). */
    struct BreakEventStatus
    {
        std::optional<uint8_t> msg0; //!< SBRMI::MP0OutBndMsg0 (0x80)
        std::optional<uint8_t> msg1; //!< SBRMI::MP0OutBndMsg1 (0x81)
    };

    /** @brief Boot status of the last break event, keyed by socket number. */
    std::map<uint8_t, BreakEventStatus> breakEventStatus;

    /** @brief Boot-time error recovery resets attempted since the last
     *  BIOS post complete (successful boot). */
    uint32_t bootTimeRecoveryAttempts = 0;

    /** @brief Outcome of the 6Ah fatal harvest delay override in the current
     *  host boot. PMFW accepts at most 5 overrides per boot and does not
     *  change its answer until the host resets, so the override is sent once
     *  per boot. */
    enum class FatalDelayState
    {
        notSent,  // nothing sent in this boot yet
        retrying, // transport error, a retry is scheduled
        set,      // the CPU accepted the override
        refused,  // the CPU refused it; final for this boot
        failed    // transport errors, retries used up
    };
    FatalDelayState fatalDelayState = FatalDelayState::notSent;

    /**
     * @brief Requests GPIO events for hardware alert handling.
     *
     * @details This function requests both-edge events on a GPIO line and
     * assigns the line's event file descriptor to the stream descriptor.
     * armAlertWait() then waits for the events.
     *
     * @param[in] gpioPin The GPIO pin to monitor.
     * @param[in] line The GPIO line to use for event detection.
     * @param[in] stream The stream descriptor used to listen for events.
     */
    void requestGPIOEvents(const std::string&, gpiod::line&,
                           boost::asio::posix::stream_descriptor&);

    /**
     * @brief Waits for the next event on an APML alert line.
     *
     * @details Calls alertEventHandler() when the line has an event. A wait
     * that fails for a reason other than shutdown is armed again after one
     * second, so alerts keep being handled.
     *
     *  @param[in] apmlAlertEvent - Stream descriptor for the APML alert event.
     *  @param[in] alertLine - GPIO line for the alert.
     *  @param[in] socket - Socket number associated with the alert.
     */
    void armAlertWait(boost::asio::posix::stream_descriptor&,
                      const gpiod::line&, size_t);

    /**
     * @brief Handler for alert events.
     *
     * @details This function is invoked when an alert event occurs on P0 or P1.
     * The function handles the event by processing the necessary response.
     *
     *  @param[in] apmlAlertEvent - Stream descriptor for the APML alert event.
     *  @param[in] alertLine - GPIO line for the alert.
     *  @param[in] socket - Socket number associated with the alert.
     */
    void alertEventHandler(boost::asio::posix::stream_descriptor&,
                           const gpiod::line&, size_t);

    /** @brief Stream descriptor for handling  APML alert events.
     *
     *  @details This stream descriptor listens for alert events related to the
     *  processor and triggers actions upon detection.
     */
    std::vector<boost::asio::posix::stream_descriptor> gpioEventDescriptors;

    /** @brief Update processor OOB configuration.
     *
     *  @details This API updates processor OOB configuration
     *  for MCA, DRAM and PCIe with the user input.
     *
     *  @param[in] oob_config_d_in - oob configuration data containing
     *  mca_oob_misc0_ec_enable, dram_cecc_oob_ec_mode,
     *  dram_cecc_leak_rate, pcie_err_reporting_en,
     *  pcie_ue_oob_counter_en and core_mca_err_reporting_en.
     *
     *  @return OOB_SUCCESS is returned upon successful call.
     *  @return APML_ERR error code is returned upon failure.
     */
    oob_status_t setRasOobConfig(struct oob_config_d_in);

    /** @brief Get processor OOB configuration.
     *
     *  @details This API reads processor OOB configuration
     *  for MCA, DRAM and PCIe.
     *
     *  @param[out] oob_config_d_in - oob configuration data containing
     *  mca_oob_misc0_ec_enable, dram_cecc_oob_ec_mode,
     *  dram_cecc_leak_rate, pcie_err_reporting_en,
     *  pcie_ue_oob_counter_en and core_mca_err_reporting_en.
     *
     *  @return OOB_SUCCESS is returned upon successful call.
     *  @return APML_ERR error code is returned upon failure.
     */
    oob_status_t getRasOobConfig(struct oob_config_d_in*);

    /** @brief Set PCIe OOB error reporting.
     *
     *  @details This API enables OOB configuration for PCIe
     *  based on PcieAerPollingEn attribute in rasConfigTable.
     *
     *  @return OOB_SUCCESS is returned upon successful call.
     *  @return APML_ERR error code is returned upon failure.
     */
    oob_status_t setPcieOobConfig();

    /** @brief Update PCIe OOB configuration.
     *
     *  @details This API updates PCIe OOB registers and enables
     *  PCIe OOB error reporting.
     *
     *  @return OOB_SUCCESS is returned upon successful call.
     *  @return APML_ERR error code is returned upon failure.
     */
    oob_status_t setPcieOobRegisters();

    /** @brief Set RAS error threshold configuration.
     *
     *  @details This API updates RAS error thresholds for
     *  MCA, DRAM and PCIe with the user input.
     *
     *  @param[in] run_time_threshold - runtime threshold configuration
     *  containing error type [00(MCA), 01(DRAM CECC), 10(PCIE_UE),
     *  11(PCIE_CE)], error count threshold and max interrupt rate.
     *
     *  @return OOB_SUCCESS is returned upon successful call.
     *  @return APML_ERR error code is returned upon failure.
     */
    oob_status_t setRasErrThreshold(struct run_time_threshold);

    /** @brief Set PCIe error threshold configuration.
     *
     *  @details This API enables PCIe error thresholds
     *  based on PcieAerThresholdEn attribute in rasConfigTable.
     *
     *  @return OOB_SUCCESS is returned upon successful call.
     *  @return APML_ERR error code is returned upon failure.
     */
    oob_status_t setPcieErrThreshold();

    /** @brief Clear the SBRMI alert mask bit.
     *
     *  @details Clears alert mask bit in SBRMI control register
     *  for the given SOC socket number.
     *
     *  @param[in] socNum - Socket number of the processor.
     */
    void clearSbrmiAlertMask(uint8_t socNum);

    /** @brief Proactively set the fatal harvest delay override in the CPU.
     *
     *  @details Arms the CPU's DelayResetOnSyncflood counter with the configured
     *  value so the system waits before resetting after a fatal error, giving the
     *  BMC time to collect MCA data. Sent once per host boot: a request is only
     *  made while nothing was sent in this boot. A refusal (status 0x1, seen as
     *  OOB_MAILBOX_CMD_ABORTED, or DataOut 0) is final for the boot; only
     *  transport errors are retried, a few times, from the io loop.
     *
     *  @param[in] isRetry - true when called by the retry timer.
     */
    void setFatalHarvestDelay(bool isRetry = false);

    /** @brief Forgets the 6Ah outcome of the previous host boot.
     *
     *  @details Called when the host powers off and at BIOS post complete (a
     *  new boot, warm or cold), where the CPU's per-boot override count and
     *  delay are back to the BIOS settings.
     */
    void resetFatalHarvestDelay();

    /** @brief Sends 6Ah when the service starts with the host already up.
     *
     *  @details A service restart keeps the outcome recorded under /run for
     *  the current boot and does not send again.
     */
    void setFatalHarvestDelayOnServiceStart();

    /** @brief Cancel runtime polling timers on control fabric error. */
    void deactivateRuntimeErrorPolling();

    /** @brief Monitors the current host power state.
     *
     *  @details This API monitors the current host power state using
     *  xyz.openbmc_project.State.Host D-bus Interface.
     */
    void currentHostStateMonitor();

    /** @brief Initializes platform-specific settings.
     *
     *  @details It initializes the platform based on the family ID.
     *  Block ID's are selected based on the platform that needs to be
     *  harvested during a crashdump. It also invokes
     *  clearSbrmiAlertMask() API to clear Sbrmi::AlertMask bit
     *
     *  The first initialization makes a single attempt to read the processor
     *  info; it never waits for PMFW, as it runs on the io_context thread.
     *
     *  @return true if the platform is initialized, false if the processor
     *  did not answer yet and the caller should retry later.
     */
    bool platformInitialize();

    /** @brief Run the PMFW-dependent initialization without blocking.
     *
     *  @details Makes one attempt (tryPlatformInitialize()). While PMFW is
     *  not serving mailbox commands (for example after a boot-time error) a
     *  retry is scheduled every second on the io_context, so APML alert
     *  handling keeps running. A new call replaces a pending retry; the host
     *  power-off cancels it.
     *
     *  @param[in] trigger - Service start or host power-on.
     */
    void initializeWhenReady(InitTrigger trigger);

    /** @brief One attempt of the PMFW-dependent initialization.
     *
     *  @details Service start: the OOB config read, or the processor info
     *  read when the OOB config command is unknown, must succeed. Host
     *  power-on: the OOB config read must succeed. Then platformInitialize()
     *  runs, and the CPUIDs are read once.
     *
     *  @param[in] trigger - Service start or host power-on.
     *
     *  @return true if the initialization completed.
     */
    bool tryPlatformInitialize(InitTrigger trigger);

    /** @brief Read the CPUID of every configured socket. */
    void readCpuIds();

    /** @brief Clear only the SBRMI control register alert mask bit.
     *
     *  @details Single read-modify-write of the SBRMI control register to
     *  unmask APML_ALERT_L, followed by a read of the read-to-clear SB-TSI
     *  status (SB-TSI shares APML_ALERT_L, see clearSbrmiAlertMask()). Unlike
     *  clearSbrmiAlertMask(), it does not clear the SBRMI alert status
     *  registers and needs no PMFW mailbox, so a latched error is preserved
     *  and asserts the alert once unmasked.
     *
     *  @param[in] socNum - Socket number of the processor.
     *  @param[in] logFailure - Log a failed register access.
     *
     *  @return true if the mask was cleared, false otherwise.
     */
    bool unmaskSbrmiAlert(uint8_t socNum, bool logFailure);

    /** @brief Unmask APML_ALERT_L on all sockets without waiting for PMFW.
     *
     *  @details Boot-time errors can be raised before PMFW is ready, and PMFW
     *  may never become ready after such an error. One quick attempt per
     *  socket, retried every second until all sockets are unmasked or the
     *  host powers off. Called at service start and at host power-on. The
     *  full clearSbrmiAlertMask() sequence still runs once PMFW answers.
     */
    void unmaskSbrmiAlertEarly();

    /** @brief Check whether the ASP reports a boot-time fatal error.
     *
     *  @details Decodes SBRMI::MP0OutBndMsg0 as captured by
     *  harvestBreakEvent(), without reading the registers again. 0xA1
     *  (BOOT_TIME_ERROR_CODE) is a boot-time fatal error. The cached entry
     *  for the socket is consumed.
     *
     *  @param[in] socNum - Socket that signaled RasStatus[reset_ctrl_err].
     *  @param[out] errTypeId - Error Type ID (MP0OutBndMsg1[4:0]), valid only
     *  when true is returned.
     *
     *  @return true if a boot-time error code was found.
     */
    bool isBootTimeError(uint8_t socNum, uint8_t& errTypeId);

    /** @brief Get the configured boot-time error recovery limit.
     *
     *  @details Reads BootTimeErrorRecoveryCount from the RAS config. Defaults
     *  to 1 if the attribute is missing (a config file kept from an older
     *  image) or invalid.
     *
     *  @return Maximum number of recovery resets for consecutive boot-time
     *  errors.
     */
    uint32_t getBootTimeRecoveryLimit();

    /** @brief Execute the RAS recovery action for a fatal error.
     *
     *  @details Wraps amd::ras::util::rasRecoveryAction(). If
     *  RasStatus[reset_ctrl_err] is set and the ASP reports a boot-time error
     *  (MP0OutBndMsg0 == 0xA1), a cold reset is done at most
     *  BootTimeErrorRecoveryCount times until the next BIOS post complete;
     *  then the error is logged and recovery stops, to avoid a reset loop.
     *  Otherwise the existing recovery policy applies unchanged.
     *
     *  @param[in] rasStatus - RasStatus byte describing the error.
     *  @param[in] socNum - Socket that signaled the error.
     */
    void executeRecoveryAction(uint8_t rasStatus, uint8_t socNum);

    /** @brief decodes the APML_ALERT_L assertion cause by checking
     *  RAS status register.
     *
     * @details It reads RAS status register and check if the APML assertion is
     * due to Fatal error or runtime error overflow and takes the necessary
     * actions.
     *
     *  @param[in] socNum - Socket number of the processor.
     */
    bool decodeInterrupt(uint8_t);

    /** @brief Check the validity of MCA banks.
     *
     * @details This function performs a validity check on the MCA banks.
     *
     *  @param[in] socNum - SoC number.
     *  @param[in] errorCheck - Pointer to the RAS df err validity check.
     *
     * @return Returns a boolean indicating whether the MCA banks are valid.
     */
    bool harvestMcaValidityCheck(uint8_t, struct ras_df_err_chk*);

    /** @brief Check the validity of runtime errors.
     *
     * @details This function performs a validity check on runtime errors.
     *
     *  @param[in] socNum - SoC number.
     *  @param[in] rt_err_category - Structure containing the runtime error
     * category.
     *  @param[in] inst - Pointer to the structure containing valid error
     * instances.
     *
     * @return Returns the status of the APML runtime validity check command.
     */
    oob_status_t runTimeErrValidityCheck(uint8_t, struct ras_rt_err_req_type,
                                         struct ras_rt_valid_err_inst*);

    /** @brief Harvest runtime errors.
     *
     * @details This function collects runtime errors based on the specified
     * error polling type
     *
     * @param[in] errorPollingType - The type of error polling.
     * @param[in] p0Inst - Structure representing a valid RAS error instance for
     * processor 0.
     * @param[in] p1Inst - Structure representing a valid RAS error instance for
     * processor 1.
     * @param[in] reqType - Request type of the validity check that returned
     * the instances (pollingMode or interruptMode).
     *
     */
    void harvestRuntimeErrors(uint8_t, struct ras_rt_valid_err_inst,
                              struct ras_rt_valid_err_inst, uint8_t);

    /** @brief Runtime MCA records already written to a CPER.
     *
     * @details Key: socket number followed by the 32 dwords of the MCA bank
     * image read with GET_BMC_RAS_RUNTIME_ERR_INFO. Value: number of later
     * polls that returned the same record and were not reported again.
     * The polling-mode validity check keeps returning a record until PMFW
     * clears the OOB bank status, so without this the same error would be
     * written to a new CPER on every poll.
     */
    std::map<std::vector<uint32_t>, uint32_t> reportedMcaRecords;

    /** @brief Decide whether a runtime MCA harvest is reported.
     *
     * @details Compares the bank image of every section in mcaPtr with the
     * records already reported. A polling-mode harvest whose records were
     * all reported before is not written to a CPER again. Interrupt-mode
     * harvests are always reported. Must be called with mcaErrorHarvestMtx
     * held.
     *
     * @param[in] sectionCount - Number of sections in mcaPtr.
     * @param[in] p0Count - Number of sections that belong to processor 0.
     * @param[in] reqType - Request type (pollingMode or interruptMode).
     *
     * @return true if a CPER must be created for this harvest.
     */
    bool filterReportedMcaRecords(uint16_t, uint16_t, uint8_t);

    /** @brief Check runtime error information.
     *
     * @details This function checks the validity of runtime error information
     * for the specified error type and request type.
     */
    void runTimeErrorInfoCheck(uint8_t, uint8_t);

    /** @brief Harvest break event data for a given socket.
     *
     * @details This function collects and logs register data related to
     * a break event from a specific SoC (socket). It initializes the
     * error record and section descriptor structures if not already
     * allocated, and populates them with CPER-compliant data including
     * processor error and context information. It reads a set of
     * registers via OOB access and stores the resulting 64-bit value
     * into the MCA data fields of the error record.
     *
     * @param[in] socNum - The socket number for which the break event
     *                     data is to be harvested.
     */
    void harvestBreakEvent(uint8_t socNum);

    /** @brief Harvest MCA data banks.
     *
     * @details This function collects data from the MCA banks.
     * It takes the socket number, the number of banks, and
     * the number of bytes per MCA bank as parameters.
     *
     **
     * @param[in] errType - The type of error to check.
     * @param[in] reqType - errorCheck - Pointer to the RAS df err validity
     *check.
     *
     */
    void harvestMcaDataBanks(uint8_t, struct ras_df_err_chk);

    /** @brief Retrieves the last transaction address.
     *
     * @details This function retrieves the last transaction address
     * of the system via APML when the syncflood occuered
     *
     * @param[in] fatalPtr - Shared pointer to a FatalCperRecord object.
     * @param[in] socNum - The SoC number.
     *
     */
    void getLastTransAddr(const std::shared_ptr<FatalCperRecord>&, uint8_t);

    /** @brief Harvests debug log ID dump data
     *
     * @details This function harvests the debug log ID data for the list
     * of the block ID's provided to the function
     *
     * @param[in] fatalPtr - Shared pointer to a FatalCperRecord object.
     * @param[in] socNum - The SoC number.
     * @param[in] blkId - The block ID.
     * @param[in] apmlRetryCount - Pointer to the APML retry count.
     * @param[out] debugLogIdOffset - Reference to the debug log ID offset.
     *
     */
    void harvestDebugLogDump(const std::shared_ptr<FatalCperRecord>&, uint8_t,
                             uint8_t, int64_t*, uint16_t&);

    /** @brief Dumps the processor error section of the CPER record
     *
     * @details This function dumps the processor error section for
     * fatal and runtime errors cper record.
     *
     * @param[in] data - Shared pointer to a PtrType object containing the data.
     * @param[in] socNum - The SoC (System on Chip) number.
     * @param[in] inst - Structure representing a valid RAS error instance.
     * @param[in] category - The error category.
     * @param[in] section - The error section.
     * @param[in] Severity - Pointer to the severity level of the error.
     * @param[in] CheckInfo - Pointer to the check information related to the
     * error.
     *
     */
    template <typename T>
    void dumpProcErrorSection(const std::shared_ptr<T>&, uint8_t,
                              struct ras_rt_valid_err_inst, uint8_t, uint16_t,
                              uint32_t*, uint64_t*);

    /** @brief Harvest DRAM CECC error counters.
     *
     * @details This function collects (CECC) error counters from DRAM.
     * It takes a structure for valid error instances and the
     * socket number as parameters.
     *
     * @param[in] inst - Structure representing a valid RAS error instance.
     * @param[in] socNum - The SoC (System on Chip) number.
     *
     */
    void harvestDramCeccErrorCounters(struct ras_rt_valid_err_inst, uint8_t);

    /** @brief Set MCA OOB configuration.
     *
     * @details This function configures the MCA and DRAM CECC settings for OOB
     * error reporting.
     */
    oob_status_t setMcaOobConfig();

    /** @brief Poll for runtime errors.
     *
     * @details This function continuously polls for runtime errors and handles
     * their configuration and processing. It sets the MCA and DRAM OOB
     * configurations, and if supported, starts separate threads for polling
     * MCA, DRAM CECC, and PCIe AER errors based on user settings.
     */
    void runTimeErrorPolling();

    /** @brief Handle MCA error polling.
     *
     * @details This function manages the polling of runtime MCA errors.
     * It checks if MCA polling is enabled, performs the runtime error
     * information check, and sets up a timer for periodic polling.
     *
     * @param[in] pollingPeriod - Pointer to the polling period in seconds.
     */
    void mcaErrorPollingHandler(int64_t*);

    /** @brief Handle DRAM CECC error polling.
     *
     * @details This function manages the polling of runtime MCA errors.
     * It checks if DRAM CECC polling is enabled, performs the runtime error
     * information check, and sets up a timer for periodic polling.
     *
     * @param[in] pollingPeriod - Pointer to the polling period in seconds.
     */
    void dramCeccErrorPollingHandler(int64_t*);

    /** @brief Handle PCIE AER error polling.
     *
     * @details This function manages the polling of runtime PCIE AER errors.
     * It checks if PCIE AER polling is enabled, performs the runtime error
     * information check, and sets up a timer for periodic polling.
     *
     * @param[in] pollingPeriod - Pointer to the polling period in seconds.
     */
    void pcieAerErrorPollingHandler(int64_t*);

    /** @brief Set MCA error threshold.
     *
     * @details This function configures the error threshold settings for MCA
     * errors.
     */
    oob_status_t setMcaErrThreshold();

    /** @brief Get OOB registers configuration.
     *
     * @details This function retrieves the OOB runtime error settings
     *
     *  @param[in] oob_config_d_in - oob configuration data containing
     *  mca_oob_misc0_ec_enable, dram_cecc_oob_ec_mode,
     *  dram_cecc_leak_rate, pcie_err_reporting_en,
     */
    oob_status_t getOobRegisters(struct oob_config_d_in*);

    /** @brief Check if CPU alerts have been processed.
     *
     * @details This function verifies whether all CPU alerts have been
     *          handled by the alert processing logic.
     *
     * @return true  If all CPU alerts have been processed successfully.
     * @return false If there are pending CPU alerts that have not been
     * processed.
     */
    bool checkIfCPUAlertsProcessed();
};

} // namespace apml
} // namespace ras
} // namespace amd
