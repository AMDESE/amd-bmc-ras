#pragma once

#include "config_manager.hpp"
#include "oem_cper.hpp"

#include <sdbusplus/asio/connection.hpp>
#include <sdbusplus/bus/match.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <mutex>
#include <optional>

constexpr size_t socket1 = 1;
constexpr size_t socket2 = 2;
constexpr size_t socket3 = 3;
constexpr size_t socket4 = 4;

// MP0 out-of-band message: SBRMI registers 0x80-0x87.
constexpr uint8_t mp0OutBndMsgBaseReg = 0x80;
constexpr size_t mp0OutBndMsgLen = 8;
constexpr uint16_t mp0OutBndMsgRetries = 3;
// Legacy (family <= 1Ah) retry budget for the same registers.
constexpr uint16_t mp0OutBndMsgLegacyRetries = 10;

// Highest processor family using the legacy BreakEvent flow (raw Mp0OutBndMsg
// bytes). Newer families (1Bh and later) log control plane errors in MCA.
constexpr uint32_t legacyPlatformFamilyId = 0x1A;

namespace amd
{
namespace ras
{
// PMFW readiness notification contract (single D-Bus signal emitted by
// amd-host-manager). Shared by the APML and PLDM managers to defer the
// PMFW-dependent platform initialization until PMFW is ready, and to tear it
// down when PMFW is not ready. The signal carries the readiness state as a
// boolean argument (true = ready, false = not ready).
constexpr auto pmfwStatusInterface = "com.amd.PmfwStatus";
constexpr auto pmfwStatusPathPrefix = "/com/amd/pmfw/host";
constexpr auto pmfwStatusSignal = "PmfwStatus";

struct CpuId
{
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
};

/** @brief Manages RAS (Reliability, Availability, and Serviceability)
 * operations.
 *
 *  @details This class is responsible for managing RAS operations, including
 * initialization, configuration, and handling of various RAS-related tasks. It
 * provides a foundation for derived classes to implement specific RAS
 * functionalities.
 *
 *  @param[in] manager - Reference to the configuration manager.
 *  @param[in] node - host node number to determine single or multi host.
 */
class Manager
{
  public:
    Manager() = delete;
    Manager(const Manager&) = delete;
    Manager(Manager&&) = delete;
    Manager& operator=(Manager&&) = delete;
    Manager(amd::ras::config::Manager&,
            std::shared_ptr<sdbusplus::asio::connection>&, std::string&);
    ~Manager() = default;

    /** @brief Initializes the RAS manager class.

     * @details This pure virtual function must be overridden by any derived
     class. It is intended to perform any necessary initialization specific to
     the derived class.
     *
     */
    virtual void init() = 0;

    /** @brief Configures the RAS manager class.

     * @details This pure virtual function must be overridden by any derived
     class. It is intended to perform any necessary configuration specific to
     the derived class such as setting thresholds from a JSON file.
     *
     */
    virtual void configure() = 0;

    /** @brief Registers event handlers for RAS alert handling.

     * @details This pure virtual function must be overridden by any derived
     class. It is intended to set up the event handling mechanism for
     receiving RAS notifications.
     *
     */
    virtual void registerEventHandler() = 0;

  protected:
    size_t errCount;
    size_t cpuCount;
    uint32_t boardId;
    uint32_t familyId;
    uint8_t progId;
    uint64_t recordId;
    std::unique_ptr<CpuId[]> cpuId;
    std::unique_ptr<uint32_t[]> uCode;
    std::unique_ptr<uint64_t[]> ppin;
    std::unique_ptr<std::string[]> inventoryPath;
    amd::ras::config::Manager& configMgr;
    std::shared_ptr<FatalCperRecord> rcd;
    std::shared_ptr<McaRuntimeCperRecord> mcaPtr;
    std::shared_ptr<McaRuntimeCperRecord> dramPtr;
    std::shared_ptr<PcieRuntimeCperRecord> pciePtr;
    std::shared_ptr<CoreDebugDumpCperRecord> coreDebugDumpPtr;
    std::string node;
    std::vector<size_t> socIndex;
    size_t whFamilyId;
    std::vector<size_t> whModels;
    std::vector<uint8_t> blockId;
    /** @brief DIMM channel letter for each UMC instance (index = UMC). */
    std::vector<char> dramCeccChannelMap;
    std::mutex harvestMutex;
    bool fatalDescriptorsInitialized = false;

    /** @brief True on legacy platforms (processor family <= 1Ah).
     *
     *  @details Set by platformInitialize() from the processor info it
     *  already reads. Defaults to true until platform initialization
     *  completes, so uninitialized platforms use the legacy BreakEvent flow.
     */
    bool legacyPlatform = true;

    /** @brief Shared D-Bus system bus connection.
     *
     *  @details Used by the common PMFW status signal subscription and by
     *  derived transports for their D-Bus interactions.
     */
    std::shared_ptr<sdbusplus::asio::connection> systemBus;

    /** @brief D-Bus match rule for the PMFW status notification signal. */
    std::unique_ptr<sdbusplus::bus::match_t> pmfwStatusMatch;

    /** @brief D-Bus match rule for the host state PropertiesChanged signal. */
    std::unique_ptr<sdbusplus::bus::match_t> hostStateMatch;

    /** @brief Clear the boot-time error recovery counter.
     *
     *  @details Called when the PMFW ready signal is received, which is sent
     *  once the host is up (successful boot).
     */
    void clearBootTimeRecoveryCounter();

    /** @brief Number of boot-time error recovery resets already attempted
     *  since the last successful boot (PMFW ready).
     */
    std::atomic<uint32_t> bootTimeRecoveryAttempts{0};

    /** @brief ASP boot status registers captured by readMp0OutBndMsg(). */
    struct BreakEventStatus
    {
        std::optional<uint8_t> msg0; //!< SBRMI::MP0OutBndMsg0 (0x80)
        std::optional<uint8_t> msg1; //!< SBRMI::MP0OutBndMsg1 (0x81)
    };

    /** @brief Boot status of the last break event, keyed by socket number. */
    std::map<uint8_t, BreakEventStatus> breakEventStatus;

    /** @brief Check whether the ASP reports a boot-time fatal error.
     *
     *  @details Decodes SBRMI::MP0OutBndMsg0 as captured by
     *  readMp0OutBndMsg(), without reading the registers again. A value of
     *  0xA1 (BOOT_TIME_ERROR_CODE) indicates a boot-time fatal error. The
     *  cached entry for the socket is consumed.
     *
     *  @param[in] socNum - Socket that signaled RasStatus[reset_ctrl_err].
     *  @param[out] errTypeId - Error Type ID (MP0OutBndMsg1[4:0]) of the
     *  boot-time error, valid only when true is returned.
     *
     *  @return true if a boot-time error code was found.
     */
    bool isBootTimeError(uint8_t socNum, uint8_t& errTypeId);

    /** @brief Get the configured boot-time error recovery limit.
     *
     *  @details Reads BootTimeErrorRecoveryCount from ras_config.json.
     *  Defaults to 1 if the attribute is missing or invalid.
     *
     *  @return Maximum number of recovery resets for consecutive boot-time
     *  errors.
     */
    uint32_t getBootTimeRecoveryLimit();

    /** @brief Execute the RAS recovery action for a fatal error.
     *
     *  @details Wraps amd::ras::util::rasRecoveryAction(). If
     *  RasStatus[reset_ctrl_err] is set and the ASP reports a boot-time
     *  error (MP0OutBndMsg0 == 0xA1), a cold reset is attempted at most
     *  BootTimeErrorRecoveryCount times until the next successful boot. When
     *  the limit is reached the error is logged and recovery is stopped to
     *  avoid a reset loop. Otherwise the normal recovery policy applies.
     *
     *  @param[in] rasStatus - RasStatus byte describing the error.
     *  @param[in] socNum - Socket that signaled the error.
     */
    void executeRecoveryAction(uint8_t rasStatus, uint8_t socNum);

    /** @brief Subscribe to the PMFW status signal from amd-host-manager.
     *
     *  @details Registers a single D-Bus signal match for the per-node PMFW
     *  status object. The signal carries the readiness state as a boolean
     *  argument; on notification it updates pmfwReady and dispatches to the
     *  transport-specific handlers via applyPmfwStatus(). Shared by the APML
     *  and PLDM managers.
     */
    void subscribePmfwSignals();

    /** @brief Apply a PMFW readiness state change.
     *
     *  @details Common handling shared by the APML and PLDM managers: records
     *  the new pmfwReady state and dispatches to the transport-specific
     *  pmfwReadyHandler() or pmfwNotReadyHandler().
     *
     *  @param[in] ready - true if PMFW is ready; false otherwise.
     */
    void applyPmfwStatus(bool ready);

    /** @brief Reconcile PMFW state when the host is already powered on.
     *
     *  @details The PMFW status signal is transient. If the host is already
     *  powered on when this service starts (e.g. a RAS restart while the host
     *  is running), the ready notification may have been missed. This common
     *  helper applies the ready state now so platform initialization is not
     *  skipped. Shared by the APML and PLDM managers.
     */
    void reconcilePmfwState();

    /** @brief Handle the transition to the PMFW-ready state.
     *
     *  @details Derived classes override this to perform the transport-specific
     *  platform initialization that requires PMFW.
     */
    virtual void pmfwReadyHandler() = 0;

    /** @brief Handle the transition to the PMFW-not-ready state.
     *
     *  @details Derived classes override this to tear down the
     *  transport-specific platform initialization while keeping the alert
     *  handlers armed to service system management control errors.
     */
    virtual void pmfwNotReadyHandler() = 0;

    /** @brief Read the board ID from the BMC environment.
     *
     *  @details Reads the hex board ID using "fw_printenv -n board_id" and
     *  stores it in boardId, which is reported as the CPER Platform ID.
     */
    void loadBoardId();

    /** @brief Get the CPU socket information.
     *
     *  @details This API reads the CPU socket information such as processor
     *  count, board ID, microcode versions, and platform PPINs.
     *
     */
    void getCpuSocketInfo();

    /** @brief Load platform configuration from JSON.
     *
     *  @details This API reads the platform configuration JSON file
     *  and populates Model, FamilyID, DebugLogID and DramCeccChannelMap fields.
     */
    void loadPlatformConfig();

    /** @brief Monitors the current host power state.
     *
     *  @details This API monitors the current host power state using
     *  xyz.openbmc_project.State.Host D-bus Interface. When the host
     *  state changes, it calls onHostStateChanged() which derived
     *  classes override for transport-specific behavior.
     */
    void currentHostStateMonitor();

    /** @brief Query whether the host is currently powered on.
     *
     *  @details Reads the CurrentHostState property of the per-node
     *  xyz.openbmc_project.State.Host object. Used to avoid blocking SBRMI
     *  access while the host is off and to reconcile PMFW state on a RAS
     *  restart (the PMFW ready/off signals are transient).
     *
     *  @return true if the host is not in the Off state; false on Off or on
     *  query failure.
     */
    bool isHostPoweredOn();

    /** @brief Called when the host power state changes.
     *
     *  @details Derived classes override this to perform
     *  transport-specific actions on host state transitions.
     *
     *  @param[in] hostOff - true if the host transitioned to Off state.
     */
    virtual void onHostStateChanged(bool hostOff) = 0;

    /** @brief Handle FCH error.
     *
     *  @details Logs the FCH error to the journal and Redfish,
     *  increments the noncorrectable other error count, and saves.
     *
     *  @param[in] socNum - Socket number where the error occurred.
     */
    void handleFchError(uint8_t socNum);

    /** @brief Number of CPER sections carried by a fatal record.
     *
     *  @details A fatal CPER holds one section per configured socket. Every
     *  transport allocates, serializes and indexes sections through this
     *  single value so the record layout always matches the topology.
     *
     *  @return Section count for the configured topology.
     */
    uint16_t fatalSectionCount() const;

    /** @brief Translate a physical socket number into its logical index.
     *
     *  @details socIndex maps the logical index used by the cpuId, ppin,
     *  uCode and CPER section arrays onto the physical socket number. This
     *  is the reverse lookup and the only sanctioned way to index those
     *  arrays from a socket number reported by hardware, since physical
     *  numbering may be sparse, reordered or node local.
     *
     *  @param[in] socNum - Physical socket number reported by hardware.
     *  @param[out] logicalIdx - Logical index of that socket on success.
     *
     *  @return true if socNum belongs to the configured topology.
     */
    bool toLogicalIndex(uint8_t socNum, size_t& logicalIdx) const;

    /** @brief Comma separated list of the configured physical sockets.
     *
     *  @details Used in diagnostics so an unexpected socket number can be
     *  compared against the topology the service was configured with.
     */
    std::string socketTopologyStr() const;

    /** @brief Validate the configured socket map.
     *
     *  @details socIndex must hold exactly cpuCount entries that are unique
     *  and usable as a CPER section index.
     *
     *  @throw std::runtime_error if the map is incomplete or inconsistent.
     */
    void validateSocketTopology() const;

    /** @brief Initialize the fatal CPER record structures.
     *
     *  @details Allocates section descriptors and error records if not
     *  already allocated, and populates the CPER header and error
     *  descriptor with fatal error information.
     *
     *  @param[in] sectionCount - Number of CPER sections.
     */
    void initFatalCperRecord(uint16_t sectionCount);

    /** @brief Process MCA bank signature IDs and PSP syndromes.
     *
     *  @details For each MCA bank, extracts signature ID fields
     *  (MCA_STATUS, MCA_IPID, MCA_SYND) and PSP syndrome values
     *  from the fatal MCA bank payload, then populates the CPER record
     *  with signature ID and FRU string information.
     *
     *  @param[in] sectionIdx - CPER section owned by the reporting socket.
     *  @param[in] numBanks - Number of MCA banks to process.
     */
    void processMcaBankSignatures(size_t sectionIdx, uint16_t numBanks);

    /** @brief Read the MP0 out-of-band message registers.
     *
     *  @details Reads SBRMI registers `0x80-0x87` (MP0OUTBNDMSG0..7) for the
     *  specified socket, one byte per entry. With the re-architected
     *  BreakEvent flow this message is only a notice that the control plane
     *  error is logged in an MCA bank. It does not carry the error itself.
     *  On newer platforms (family > 1Ah) each read is retried a small,
     *  bounded number of times so the BMC stays inside the firmware delay
     *  before the reset. Legacy platforms keep the legacy retry budget.
     *
     *  @param[in] socNum - Socket number.
     *  @param[out] msg - Message bytes. Bytes that failed to read are set to
     *              the BAADDA7A pattern.
     *
     *  @return Number of bytes read successfully.
     */
    size_t readMp0OutBndMsg(uint8_t socNum,
                            std::array<uint32_t, mp0OutBndMsgLen>& msg);

    /** @brief Log the MP0 out-of-band message.
     *
     *  @param[in] socNum - Socket number.
     *  @param[in] msg - Message bytes from readMp0OutBndMsg().
     */
    void logMp0OutBndMsg(
        uint8_t socNum, const std::array<uint32_t, mp0OutBndMsgLen>& msg) const;

    /** @brief Build a fatal CPER from the MP0 out-of-band message only.
     *
     *  @details Fallback used when the logging MCA bank cannot be read. It
     *  stores the raw `Mp0OutBndMsg` bytes in a single-bank section so a
     *  control plane failure is never recorded as empty.
     *
     *  @param[in] socNum - Socket number.
     *  @param[in] notice - Message bytes the caller already read with
     *             readMp0OutBndMsg(). If null, the message is read here.
     *             Passing it avoids a second read, which would spend the
     *             retry budget again on registers that already failed.
     */
    void harvestMp0OutBndMsg(
        uint8_t socNum,
        const std::array<uint32_t, mp0OutBndMsgLen>* notice = nullptr);

    /** @brief Clean up the fatal CPER record.
     *
     *  @details Frees the SectionDescriptor and ErrorRecord arrays
     *  and resets the shared pointer to nullptr.
     */
    void cleanupFatalCperRecord();
};

} // namespace ras
} // namespace amd
