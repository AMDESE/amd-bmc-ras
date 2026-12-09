#pragma once

#include "base_manager.hpp"

#include <sys/inotify.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/posix/stream_descriptor.hpp>
#include <sdbusplus/asio/connection.hpp>
#include <sdbusplus/asio/object_server.hpp>

#include <array>
#include <memory>
#include <string>

namespace amd
{
namespace ras
{
namespace pmic
{

/**
 * @brief Imports DIMM PMIC fatal error CPER files into the crashdump rotation.
 *
 * @details The PMIC CPER files are created by amd-health-mgr (through
 * dimm-pmic-data.sh) while the host is in S5, so the PMIC_CPER_DIR directory
 * is watched with inotify and every new CPER file is moved into RAS_DIR under
 * the next CPER index.
 */
class CperMonitor
{
  public:
    CperMonitor() = delete;
    CperMonitor(const CperMonitor&) = delete;
    CperMonitor& operator=(const CperMonitor&) = delete;
    CperMonitor(CperMonitor&&) = delete;
    CperMonitor& operator=(CperMonitor&&) = delete;
    ~CperMonitor() = default;

    /** @brief Imports the existing PMIC CPER files and starts watching for new
     * ones.
     *
     *  @param[in] io - The io context the inotify watch is scheduled on.
     *  @param[in] objectServer - The D-Bus object server.
     *  @param[in] rasManager - RAS manager owning the CPER index.
     *  @param[in] node - host node number to determine single or multi host.
     */
    CperMonitor(boost::asio::io_context& io,
                sdbusplus::asio::object_server& objectServer,
                amd::ras::Manager& rasManager, const std::string& node);

  private:
    void scheduleRead();
    void handleEvents(size_t bytesRead);
    void importCpers();

    sdbusplus::asio::object_server& objectServer;
    amd::ras::Manager& rasManager;
    std::string node;
    boost::asio::posix::stream_descriptor inotifyDescriptor;
    alignas(inotify_event) std::array<char, 4096> eventBuffer{};
};

} // namespace pmic
} // namespace ras
} // namespace amd
