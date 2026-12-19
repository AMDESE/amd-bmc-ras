// Host unit tests for the control plane error flow (FWDEV-164009).
// Built only with -Dtests=true; -fno-access-control lets the test reach the
// protected/private members without touching production code.
#include "apml_manager.hpp"
#include "config_manager.hpp"
#include "fake_apml.hpp"

#include <boost/asio/io_context.hpp>
#include <sdbusplus/asio/connection.hpp>
#include <sdbusplus/asio/object_server.hpp>

#include <memory>
#include <string>

#include <gtest/gtest.h>

namespace
{
constexpr size_t notice8 = 8; // bytes in the notice (mp0OutBndMsgLen)
} // namespace

class ControlPlaneTest : public ::testing::Test
{
  protected:
    static void SetUpTestSuite()
    {
        node = "0";
        io = std::make_unique<boost::asio::io_context>();
        bus = std::make_shared<sdbusplus::asio::connection>(*io);
        server = std::make_unique<sdbusplus::asio::object_server>(bus);
        cfg = std::make_unique<amd::ras::config::Manager>(*server, bus, node);
        mgr = std::make_unique<amd::ras::apml::Manager>(*cfg, *server, bus, *io,
                                                        node);
    }

    void SetUp() override
    {
        fake().reset();
        mgr->legacyPlatform = true;
        // One-socket topology, so the CPER record can be built.
        mgr->socIndex = {0};
        mgr->cpuCount = 1;
        alloc(mgr->cpuId);
        alloc(mgr->ppin);
        alloc(mgr->uCode);
    }

    // Per-socket arrays the service sizes during platform init.
    template <class P>
    static void alloc(P& p)
    {
        p = P(new typename P::element_type[4]());
    }

    static uint64_t otherErrors()
    {
        return amd::ras::config::Manager::noncorrectableOtherErrors[0];
    }

    static int64_t apmlRetries()
    {
        auto v = cfg->getAttribute("ApmlRetries");
        return *std::get_if<int64_t>(&v);
    }

    static std::string node;
    static std::unique_ptr<boost::asio::io_context> io;
    static std::shared_ptr<sdbusplus::asio::connection> bus;
    static std::unique_ptr<sdbusplus::asio::object_server> server;
    static std::unique_ptr<amd::ras::config::Manager> cfg;
    static std::unique_ptr<amd::ras::apml::Manager> mgr;
};

std::string ControlPlaneTest::node;
std::unique_ptr<boost::asio::io_context> ControlPlaneTest::io;
std::shared_ptr<sdbusplus::asio::connection> ControlPlaneTest::bus;
std::unique_ptr<sdbusplus::asio::object_server> ControlPlaneTest::server;
std::unique_ptr<amd::ras::config::Manager> ControlPlaneTest::cfg;
std::unique_ptr<amd::ras::apml::Manager> ControlPlaneTest::mgr;

// TC-1: the notice read budget. One read plus the retries, per byte.
TEST_F(ControlPlaneTest, NoticeReadNewPlatformUsesSmallBudget)
{
    mgr->legacyPlatform = false;
    fake().readByte = [](uint8_t, uint16_t, uint8_t*) {
        return OOB_MAILBOX_CMD_UNKNOWN;
    };
    std::array<uint32_t, notice8> msg{};
    EXPECT_EQ(mgr->readMp0OutBndMsg(0, msg), 0u);
    EXPECT_EQ(fake().readByteCalls, notice8 * 4u);
    EXPECT_EQ(fake().sleepCalls, notice8 * 3u);
}

TEST_F(ControlPlaneTest, NoticeReadLegacyPlatformKeepsLargeBudget)
{
    mgr->legacyPlatform = true;
    fake().readByte = [](uint8_t, uint16_t, uint8_t*) {
        return OOB_MAILBOX_CMD_UNKNOWN;
    };
    std::array<uint32_t, notice8> msg{};
    EXPECT_EQ(mgr->readMp0OutBndMsg(0, msg), 0u);
    EXPECT_EQ(fake().readByteCalls, notice8 * 11u);
    EXPECT_EQ(fake().sleepCalls, notice8 * 10u);
}

TEST_F(ControlPlaneTest, NoticeReadSucceedsFirstTry)
{
    mgr->legacyPlatform = false;
    std::array<uint32_t, notice8> msg{};
    EXPECT_EQ(mgr->readMp0OutBndMsg(0, msg), notice8);
    EXPECT_EQ(fake().readByteCalls, notice8);
    EXPECT_EQ(fake().sleepCalls, 0u);
}

// TC-2: the MCA validity check when no bank is ever valid. Records how many
// reads the loop makes against the configured ApmlRetries.
TEST_F(ControlPlaneTest, ValidityCheckNeverValid)
{
    struct ras_df_err_chk check = {};
    EXPECT_FALSE(mgr->harvestMcaValidityCheck(0, &check));
    EXPECT_EQ(fake().validityCalls, static_cast<size_t>(apmlRetries()) + 1u);
}

// TC-3: a valid bank count on the second read stops the loop.
TEST_F(ControlPlaneTest, ValidityCheckValidOnSecondRead)
{
    fake().validity = [](uint8_t, uint8_t, struct ras_df_err_chk* c) {
        static size_t n = 0;
        c->df_block_instances = (++n >= 2) ? 4 : 0;
        return OOB_SUCCESS;
    };
    struct ras_df_err_chk check = {};
    EXPECT_TRUE(mgr->harvestMcaValidityCheck(0, &check));
    EXPECT_EQ(fake().validityCalls, 2u);
}

// TC-4: legacy platform keeps the old flow. The raw message is read once,
// the MCA bank is never read, and the other-error counter goes up.
TEST_F(ControlPlaneTest, ControlPlaneLegacyReportsRawMessageOnly)
{
    mgr->legacyPlatform = true;
    const uint64_t before = otherErrors();
    mgr->harvestControlPlaneError(0);
    EXPECT_EQ(fake().readByteCalls, notice8);
    EXPECT_EQ(fake().validityCalls, 0u);
    EXPECT_EQ(otherErrors(), before + 1u);
}

// TC-5: new platform, no valid MCA bank. The notice is read once and reused
// by the fallback, the validity check runs its full budget, and the error is
// counted once.
TEST_F(ControlPlaneTest, ControlPlaneNewPlatformFallsBackToRawMessage)
{
    mgr->legacyPlatform = false;
    const uint64_t before = otherErrors();
    mgr->harvestControlPlaneError(0);
    EXPECT_EQ(fake().readByteCalls, notice8);
    EXPECT_EQ(fake().validityCalls, static_cast<size_t>(apmlRetries()) + 1u);
    EXPECT_EQ(fake().dumpCalls, 0u);
    EXPECT_EQ(otherErrors(), before + 1u);
}

// TC-6: new platform, valid MCA bank. The loop stops after one validity read,
// then harvestMcaDataBanks -> getLastTransAddr makes one more (block 0), so
// two in total. The raw-message fallback is not used (notice read once).
TEST_F(ControlPlaneTest, ControlPlaneNewPlatformHarvestsMcaBank)
{
    mgr->legacyPlatform = false;
    fake().validity = [](uint8_t, uint8_t, struct ras_df_err_chk* c) {
        c->df_block_instances = 1;
        c->err_log_len = 8;
        return OOB_SUCCESS;
    };
    mgr->harvestControlPlaneError(0);
    EXPECT_EQ(fake().validityCalls, 2u);
    EXPECT_EQ(fake().readByteCalls, notice8);
}
