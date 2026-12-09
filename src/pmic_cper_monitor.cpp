#include "pmic_cper_monitor.hpp"

#include "utils/cper.hpp"

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <phosphor-logging/lg2.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <string_view>
#include <vector>

namespace amd
{
namespace ras
{
namespace pmic
{

CperMonitor::CperMonitor(boost::asio::io_context& io,
                         sdbusplus::asio::object_server& objectServer,
                         amd::ras::Manager& rasManager,
                         const std::string& node) :
    objectServer(objectServer), rasManager(rasManager), node(node),
    inotifyDescriptor(io)
{
    std::error_code ec;
    std::filesystem::create_directories(PMIC_CPER_DIR, ec);
    if (ec)
    {
        lg2::error("Failed to create {DIR}: {ERROR}", "DIR",
                   std::string(PMIC_CPER_DIR), "ERROR", ec.message());
    }

    importCpers();

    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0)
    {
        lg2::error("Failed to initialize inotify for PMIC CPER files: {ERROR}",
                   "ERROR", std::strerror(errno));
        return;
    }
    inotifyDescriptor.assign(fd);

    // dimm-pmic-data.sh stages the CPER in /run/initramfs and moves it into
    // PMIC_CPER_DIR, which is either a rename (IN_MOVED_TO) or a copy across
    // filesystems (IN_CLOSE_WRITE).
    if (inotify_add_watch(fd, PMIC_CPER_DIR, IN_CLOSE_WRITE | IN_MOVED_TO) < 0)
    {
        lg2::error("Failed to watch {DIR}: {ERROR}", "DIR",
                   std::string(PMIC_CPER_DIR), "ERROR", std::strerror(errno));
        inotifyDescriptor.close();
        return;
    }

    lg2::info("Monitoring {DIR} for PMIC CPER files", "DIR",
              std::string(PMIC_CPER_DIR));
    scheduleRead();
}

void CperMonitor::scheduleRead()
{
    inotifyDescriptor.async_read_some(
        boost::asio::buffer(eventBuffer),
        [this](const boost::system::error_code& ec, size_t bytesRead) {
            if (ec)
            {
                if (ec != boost::asio::error::operation_aborted)
                {
                    lg2::error("PMIC CPER inotify read failed: {ERROR}",
                               "ERROR", ec.message());
                }
                return;
            }
            handleEvents(bytesRead);
            scheduleRead();
        });
}

void CperMonitor::handleEvents(size_t bytesRead)
{
    bool cperChanged = false;

    for (size_t offset = 0; offset + sizeof(inotify_event) <= bytesRead;)
    {
        const auto* event =
            reinterpret_cast<const inotify_event*>(eventBuffer.data() + offset);

        if ((event->mask & IN_Q_OVERFLOW) != 0U ||
            (event->len > 0 &&
             std::string_view(event->name).ends_with(".cper")))
        {
            cperChanged = true;
        }
        offset += sizeof(inotify_event) + event->len;
    }

    if (cperChanged)
    {
        importCpers();
    }
}

void CperMonitor::importCpers()
{
    std::vector<std::filesystem::directory_entry> cpers;
    std::error_code ec;

    for (const auto& entry :
         std::filesystem::directory_iterator(PMIC_CPER_DIR, ec))
    {
        if (entry.is_regular_file(ec) &&
            amd::ras::util::cper::isPmicCperOwnedByNode(
                entry.path().filename().string(), node))
        {
            cpers.push_back(entry);
        }
    }

    // Oldest first, so the newest CPER lands on the highest index.
    std::ranges::sort(cpers, {}, [](const auto& entry) {
        std::error_code timeEc;
        return entry.last_write_time(timeEc);
    });

    for (const auto& entry : cpers)
    {
        rasManager.importPmicCper(entry.path(), objectServer);
    }
}

} // namespace pmic
} // namespace ras
} // namespace amd
