// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net.h>
#include <net_processing.h>
#include <node/txreconciliation.h>
#include <node/txreconciliation_impl.h>
#include <protocol.h>

#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <test/util/validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>

using namespace node;

/** Testing setup with transaction reconciliation enabled, for the tests that drive
 *  announcements through PeerManager rather than the tracker directly. */
struct TxReconciliationRelaySetup : public TestingSetup {
    TxReconciliationRelaySetup()
        : TestingSetup{ChainType::REGTEST,
                       TestOpts{.extra_args = {"-txreconciliation", "-txsendrate=1000"}}}
    {
        // We don't reconcile during IBD, so jump out of it to be able to test reconciliation.
        static_cast<TestChainstateManager&>(*m_node.chainman).JumpOutOfIbd();
    }

    ~TxReconciliationRelaySetup()
    {
        // The connman owns the test nodes and deletes them here, so this has to run before
        // the base fixture tears the connman down.
        static_cast<ConnmanTestMsg&>(*m_node.connman).ClearTestNodes();
    }

    /** Connect an inbound peer and complete a reconciliation handshake with it. */
    CNode& AddReconciliationPeer(NodeId id) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex)
    {
        auto& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
        auto* node = new CNode{id,
                               /*sock=*/nullptr,
                               CAddress{},
                               /*nKeyedNetGroupIn=*/0,
                               /*nLocalHostNonceIn=*/0,
                               CAddress{},
                               /*addrNameIn=*/"",
                               ConnectionType::INBOUND,
                               /*inbound_onion=*/false,
                               /*network_key=*/0};
        connman.AddTestNode(*node);

        // Exchange VERSION only: the peer has to send its SENDTXRCNCL before VERACK
        connman.Handshake(*node, /*successfully_connected=*/false,
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          PROTOCOL_VERSION, /*relay_txs=*/true);

        connman.ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::WTXIDRELAY));
        connman.ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::SENDTXRCNCL, TXRECONCILIATION_VERSION, /*salt=*/uint64_t{1}));
        connman.ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::VERACK));
        node->fPauseSend = false;
        for (int i = 0; i < 3; ++i) connman.ProcessMessagesOnce(*node);
        BOOST_REQUIRE(node->fSuccessfullyConnected);
        m_node.peerman->SendMessages(*node);
        connman.FlushSendBuffer(*node);
        return *node;
    }

    /** Whether the node has a message of the given type queued for this peer. */
    bool HasPendingMsgType(CNode& node, const std::string& msg_type)
    {
        LOCK(node.cs_vSend);
        const auto& [to_send, _more, next_msg_type] = node.m_transport->GetBytesToSend(false);
        return (!to_send.empty() && next_msg_type == msg_type) ||
               std::ranges::any_of(node.vSendMsg, [&](const CSerializedNetMsg& msg) { return msg.m_type == msg_type; });
    }

    /** Add a random transaction straight to the mempool, no validation involved. */
    CTransactionRef AddMempoolTx()
    {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        // A distinct input per transaction, so that they don't conflict
        mtx.vin[0].prevout = COutPoint{Txid::FromUint256(m_rng.rand256()), 0};
        mtx.vout.resize(1);
        mtx.vout[0].nValue = 1000;
        const auto tx{MakeTransactionRef(mtx)};
        TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper{}.FromTx(tx));
        return tx;
    }

    /** Advance the clock until everything queued for the peer has been announced. */
    void DrainAnnouncements(CNode& node, FakeNodeClock& clock) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex)
    {
        // Announcements wait on a randomized trickle timer and on the rate limiter. A few iterations
        // are enough; the rest is margin.
        CNodeStateStats stats;
        PeerManagerInfo info;
        for (int i = 0; i < 60; ++i) {
            clock += 1s;
            m_node.peerman->SendMessages(node);
            BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(node.GetId(), stats));
            info = m_node.peerman->GetInfo();
            if (stats.m_inv_to_send == 0 && info.inbound_bucket.backlog_count == 0) return;
        }
        BOOST_FAIL("announcements did not drain: inv_to_send=" << stats.m_inv_to_send
                   << " backlog=" << info.inbound_bucket.backlog_count);
    }
};

BOOST_FIXTURE_TEST_SUITE(txreconciliation_tests, BasicTestingSetup)

constexpr uint64_t REMOTE_SALT = 0;

// A pair of wtxids whose short ids collide when the salts are 2 and 1
const Wtxid COLLIDING_WTXID{Wtxid::FromUint256(uint256("fdfb332e93ecd3b28835f51f9d999278dba2c10fb45611229a17136a00a4d3c9"))};
const Wtxid COLLIDING_WTXID_2{Wtxid::FromUint256(uint256("8f16f117d30b68c6fcdd1ee033d2b4f8aba719088e5aff78c8f9536aeb1388b4"))};

// Add n random wtxids to a peer's reconciliation set (skipping short id collisions), and return them
template <typename Tracker>
std::vector<Wtxid> AddTxsToReconSet(Tracker& tracker, NodeId peer_id, size_t n, FastRandomContext& rng)
{
    std::vector<Wtxid> added_txs;
    while (added_txs.size() < n) {
        const auto wtxid{Wtxid::FromUint256(rng.rand256())};
        if (!tracker.AddToSet(peer_id, wtxid).has_value()) added_txs.push_back(wtxid);
    }
    return added_txs;
}

// Take a peer through the whole registration
void AddRegisteredPeer(TxReconciliationTracker& tracker, NodeId peer_id, bool is_peer_inbound)
{
    tracker.PreRegisterPeer(peer_id);
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id, is_peer_inbound, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
}

// Same, choosing both salts
void AddRegisteredPeer(TxReconciliationTrackerImpl& tracker, NodeId peer_id, bool is_peer_inbound, uint64_t local_salt, uint64_t remote_salt)
{
    tracker.PreRegisterPeer(peer_id, local_salt);
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id, is_peer_inbound, TXRECONCILIATION_VERSION, remote_salt).has_value());
}

BOOST_AUTO_TEST_CASE(RegisterPeerTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);

    // Prepare a peer for reconciliation.
    tracker.PreRegisterPeer(0);

    // Invalid version.
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(/*peer_id=*/0, /*is_peer_inbound=*/true,
                                           /*peer_recon_version=*/0, REMOTE_SALT).value(),
                      ReconciliationError::PROTOCOL_VIOLATION);

    // Valid registration (inbound and outbound peers).
    BOOST_REQUIRE(!tracker.IsPeerRegistered(0));
    BOOST_REQUIRE(!tracker.RegisterPeer(0, true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(0));
    BOOST_REQUIRE(!tracker.IsPeerRegistered(1));
    tracker.PreRegisterPeer(1);
    BOOST_REQUIRE(!tracker.RegisterPeer(1, false, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(1));

    // Reconciliation version is higher than ours, should be able to register.
    BOOST_REQUIRE(!tracker.IsPeerRegistered(2));
    tracker.PreRegisterPeer(2);
    BOOST_REQUIRE(!tracker.RegisterPeer(2, true, TXRECONCILIATION_VERSION+1, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(2));

    // Try registering for the second time.
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(1, false, TXRECONCILIATION_VERSION, REMOTE_SALT).value(), ReconciliationError::ALREADY_REGISTERED);

    // Do not register if there were no pre-registration for the peer.
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(100, true, TXRECONCILIATION_VERSION, REMOTE_SALT).value(), ReconciliationError::NOT_FOUND);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(100));
}

BOOST_AUTO_TEST_CASE(IsPeerRegisteredTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;

    // Neither unregistered nor just pre-registered peers count as registered.
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));

    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(peer_id0));

    // Forgotten peers do not count either.
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));
}

BOOST_AUTO_TEST_CASE(ForgetPeerTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;

    // Removing peer after pre-registering works and does not let to register the peer.
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));
    tracker.PreRegisterPeer(peer_id0);
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).value(), ReconciliationError::NOT_FOUND);

    // Removing peer after it is registered works.
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(peer_id0));
    // Removing a non-existing peer does nothing, and leaves other peers alone
    tracker.ForgetPeer(/*peer_id=*/1);
    BOOST_REQUIRE(tracker.IsPeerRegistered(peer_id0));
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));

    // A registered outbound peer that was never queued (it did not complete the handshake) can be
    // removed
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/false);
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));

    // Removing a queued peer takes it out of the queue, so it can be queued again if it comes back
    for (int i = 0; i < 2; ++i) {
        AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/false);
        BOOST_REQUIRE(tracker.EnqueuePeer(peer_id0));
        tracker.ForgetPeer(peer_id0);
    }
}

BOOST_AUTO_TEST_CASE(AddToSetTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    FastRandomContext frc{/*fDeterministic=*/true};
    const Wtxid wtxid{Wtxid::FromUint256(frc.rand256())};

    // Adding to the set of a peer that is not registered, or just pre-registered, fails
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id0, wtxid).value().m_error, ReconciliationError::NOT_FOUND);
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id0, wtxid).value().m_error, ReconciliationError::NOT_FOUND);

    // Once the peer is registered, it works
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(!tracker.AddToSet(peer_id0, wtxid).has_value());

    // And it fails again once the peer is forgotten
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id0, wtxid).value().m_error, ReconciliationError::NOT_FOUND);

    // The set can be filled up to MAX_RECONSET_SIZE
    NodeId peer_id1 = 1;
    AddRegisteredPeer(tracker, peer_id1, /*is_peer_inbound=*/true);
    const auto added_txs{AddTxsToReconSet(tracker, peer_id1, MAX_RECONSET_SIZE, frc)};
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id1, Wtxid::FromUint256(frc.rand256())).value().m_error, ReconciliationError::FULL_RECON_SET);

    // Adding a transaction that is already in the set is not an error, even if the set is full
    BOOST_REQUIRE(!tracker.AddToSet(peer_id1, added_txs.back()).has_value());
}

BOOST_AUTO_TEST_CASE(AddToSetCollisionTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true, /*local_salt=*/2, /*remote_salt=*/1);

    // Adding a transaction whose short id collides with one in the set fails, reporting the latter
    BOOST_REQUIRE(!tracker.AddToSet(peer_id0, COLLIDING_WTXID).has_value());
    const auto error{tracker.AddToSet(peer_id0, COLLIDING_WTXID_2).value()};
    BOOST_REQUIRE_EQUAL(error.m_error, ReconciliationError::SHORTID_COLLISION);
    BOOST_REQUIRE_EQUAL(error.GetCollision(), COLLIDING_WTXID);
}

BOOST_AUTO_TEST_CASE(TryRemovingFromSetTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    // Use a pair of colliding transactions, and the salts they collide under
    const Wtxid wtxid{COLLIDING_WTXID};
    const Wtxid collision{COLLIDING_WTXID_2};

    // Removing from the set of a peer that is not registered, or just pre-registered, fails
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));
    tracker.PreRegisterPeer(peer_id0, /*local_salt=*/2);
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));

    // Once the peer is registered, only a transaction that is in the set can be removed, and only once
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, /*remote_salt=*/1).has_value());
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));
    BOOST_REQUIRE(!tracker.AddToSet(peer_id0, wtxid).has_value());
    BOOST_REQUIRE(tracker.TryRemovingFromSet(peer_id0, wtxid));
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));

    // A transaction colliding with one in the set cannot be removed. Trying to must not drop the
    // short id of the one in the set either, or a later collision with it would go undetected.
    BOOST_REQUIRE(!tracker.AddToSet(peer_id0, wtxid).has_value());
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, collision));
    const auto error{tracker.AddToSet(peer_id0, collision).value()};
    BOOST_REQUIRE_EQUAL(error.m_error, ReconciliationError::SHORTID_COLLISION);
    BOOST_REQUIRE_EQUAL(error.GetCollision(), wtxid);

    // Removing fails once the peer is forgotten
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));
}

// Once a peer's reconciliation set is full, further transactions have to be fanned out instead.
BOOST_FIXTURE_TEST_CASE(AnnounceTxsFullReconciliationSet, TxReconciliationRelaySetup)
{
    // A short id collision would get a transaction fanned out early. Use a fixed seed to prevent it.
    SeedRandomForTest(SeedRand::ZEROS);
    LOCK(NetEventsInterface::g_msgproc_mutex);
    FakeNodeClock clock{};
    CNode& recon{AddReconciliationPeer(0)};
    auto& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);

    // Fill the set. Nothing is announced.
    {
        ASSERT_DEBUG_LOG("to the reconciliation set");
        for (uint32_t i = 0; i < MAX_RECONSET_SIZE; ++i) {
            m_node.peerman->InitiateTxBroadcastToAll(AddMempoolTx()->GetWitnessHash());
        }
        DrainAnnouncements(recon, clock);
    }
    BOOST_CHECK(!HasPendingMsgType(recon, NetMsgType::INV));
    connman.FlushSendBuffer(recon);

    // The next one no longer fits in the set, so it is announced
    {
        ASSERT_DEBUG_LOG("Reconciliation set maximum size reached");
        m_node.peerman->InitiateTxBroadcastToAll(AddMempoolTx()->GetWitnessHash());
        DrainAnnouncements(recon, clock);
    }
    BOOST_CHECK(HasPendingMsgType(recon, NetMsgType::INV));
    BOOST_CHECK(!recon.fDisconnect);
}

BOOST_AUTO_TEST_SUITE_END()
