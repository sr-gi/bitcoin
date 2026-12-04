// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net.h>
#include <net_processing.h>
#include <node/minisketchwrapper.h>
#include <node/txreconciliation.h>
#include <node/txreconciliation_impl.h>
#include <protocol.h>

#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/time.h>
#include <test/util/txmempool.h>
#include <test/util/validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cmath>
#include <limits>
#include <set>
#include <span>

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

    /** Connect an inbound peer, without negotiating reconciliation. */
    CNode& AddInboundPeer(NodeId id) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex)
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
        connman.Handshake(*node, /*successfully_connected=*/true,
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          PROTOCOL_VERSION, /*relay_txs=*/true);
        return *node;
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
// Our q coefficient as sent in a reconciliation request: rounded up, as BIP-330 requires
const uint16_t Q_FORMATTED{static_cast<uint16_t>(std::ceil(Q * Q_PRECISION))};

// A pair of wtxids whose short ids collide when the salts are 2 and 1
const Wtxid COLLIDING_WTXID{Wtxid::FromUint256(uint256("fdfb332e93ecd3b28835f51f9d999278dba2c10fb45611229a17136a00a4d3c9"))};
const Wtxid COLLIDING_WTXID_2{Wtxid::FromUint256(uint256("8f16f117d30b68c6fcdd1ee033d2b4f8aba719088e5aff78c8f9536aeb1388b4"))};

// A reconciliation state to compute the short ids of a peer registered with the given salts
TxReconciliationState StateForSalts(uint64_t local_salt, uint64_t remote_salt)
{
    const uint256 full_salt{ComputeSalt(local_salt, remote_salt)};
    return TxReconciliationState{/*we_initiate=*/false, full_salt.GetUint64(0), full_salt.GetUint64(1)};
}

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

BOOST_AUTO_TEST_CASE(IsPeerNextToReconcileWithTest)
{
    // Freeze the time, which EnqueuePeer reads to schedule the first request
    FakeNodeClock clock{};
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    auto now{GetTime<std::chrono::microseconds>()};

    // A peer that is not registered cannot be queued, and one that is not queued is never next
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id0, now));
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE(!tracker.EnqueuePeer(peer_id0));
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id0, now));
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/false, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id0, now + 2 * RECON_REQUEST_INTERVAL));

    // A peer can only be queued once
    BOOST_REQUIRE(tracker.EnqueuePeer(peer_id0));
    BOOST_REQUIRE(!tracker.EnqueuePeer(peer_id0));

    // The first peer queued waits a whole RECON_REQUEST_INTERVAL, to let transactions pile up
    now += RECON_REQUEST_INTERVAL - 1s;
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id0, now));
    now += 1s;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id0, now));
    // Being the only peer queued, it is next again after another interval
    now += RECON_REQUEST_INTERVAL;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id0, now));

    // While it has a reconciliation pending the next request is not scheduled, so it stays next
    BOOST_REQUIRE(std::holds_alternative<ReconCoefficients>(tracker.InitiateReconciliationRequest(peer_id0)));
    now += RECON_REQUEST_INTERVAL;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id0, now));
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id0, now));
    tracker.ForgetPeer(peer_id0);

    // Inbound peers are never queued, since we don't initiate reconciliations with them
    NodeId peer_id_inbound = 3;
    AddRegisteredPeer(tracker, peer_id_inbound, /*is_peer_inbound=*/true);
    BOOST_REQUIRE(!tracker.EnqueuePeer(peer_id_inbound));
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id_inbound, now + RECON_REQUEST_INTERVAL));

    // With two peers queued, only the one at the front of the queue is next
    NodeId peer_id1 = 1, peer_id2 = 2;
    for (auto peer_id : {peer_id1, peer_id2}) {
        AddRegisteredPeer(tracker, peer_id, /*is_peer_inbound=*/false);
        BOOST_REQUIRE(tracker.EnqueuePeer(peer_id));
    }
    now += RECON_REQUEST_INTERVAL;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id1, now));
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id2, now));

    // They take turns every RECON_REQUEST_INTERVAL / 2
    now += RECON_REQUEST_INTERVAL / 2;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id2, now));
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id1, now));
    now += RECON_REQUEST_INTERVAL / 2;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id1, now));
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id2, now));

    // A peer with a reconciliation pending still gets its turn (the request is refused later, by
    // InitiateReconciliationRequest), but without delaying the next peer: peer1 is next right away
    BOOST_REQUIRE(std::holds_alternative<ReconCoefficients>(tracker.InitiateReconciliationRequest(peer_id2)));
    now += RECON_REQUEST_INTERVAL / 2;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id2, now));
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id1, now));
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id2, now));

    // A forgotten peer is never next. The one left is next every RECON_REQUEST_INTERVAL again
    tracker.ForgetPeer(peer_id2);
    now += RECON_REQUEST_INTERVAL / 2;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id1, now));
    now += RECON_REQUEST_INTERVAL - 1s;
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id1, now));
    now += 1s;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(peer_id1, now));
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(peer_id2, now + RECON_REQUEST_INTERVAL));
}

// An outbound peer registers when it sends SENDTXRCNCL, before completing the handshake. If that
// queued it, a peer withholding VERACK would sit at the front of the queue, where it is never
// scheduled, stalling reconciliation with every other peer.
BOOST_AUTO_TEST_CASE(PreHandshakePeerDoesNotBlockQueueTest)
{
    FakeNodeClock clock{};
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId stalling_peer = 0, honest_peer = 1;
    auto now{GetTime<std::chrono::microseconds>()};

    AddRegisteredPeer(tracker, stalling_peer, /*is_peer_inbound=*/false);
    AddRegisteredPeer(tracker, honest_peer, /*is_peer_inbound=*/false);
    BOOST_REQUIRE(tracker.EnqueuePeer(honest_peer));

    // The honest peer is the only one queued, so it gets every turn
    for (int i = 0; i < 2; ++i) {
        now += RECON_REQUEST_INTERVAL;
        BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(stalling_peer, now));
        BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(honest_peer, now));
    }

    // Once it completes the handshake, the stalling peer joins the queue behind the honest one
    BOOST_REQUIRE(tracker.EnqueuePeer(stalling_peer));
    now += RECON_REQUEST_INTERVAL;
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(stalling_peer, now));
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(honest_peer, now));
    now += RECON_REQUEST_INTERVAL / 2;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(stalling_peer, now));

    // Forgetting a registered peer that was never queued leaves the queue untouched
    NodeId dropped_peer = 2;
    AddRegisteredPeer(tracker, dropped_peer, /*is_peer_inbound=*/false);
    tracker.ForgetPeer(dropped_peer);
    now += RECON_REQUEST_INTERVAL / 2;
    BOOST_REQUIRE(!tracker.IsPeerNextToReconcileWith(stalling_peer, now));
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(honest_peer, now));
    now += RECON_REQUEST_INTERVAL / 2;
    BOOST_REQUIRE(tracker.IsPeerNextToReconcileWith(stalling_peer, now));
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

BOOST_AUTO_TEST_CASE(RemoveFromSetsTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0, peer_id1 = 1, peer_id2 = 2;
    FastRandomContext frc{/*fDeterministic=*/true};
    const Wtxid wtxid{Wtxid::FromUint256(frc.rand256())};

    // The transaction is removed from the set of every peer, along with its short id (otherwise a
    // later transaction with the same short id would be flagged as a collision)
    for (auto peer_id : {peer_id0, peer_id1}) {
        AddRegisteredPeer(tracker, peer_id, /*is_peer_inbound=*/true, /*local_salt=*/frc.rand64(), REMOTE_SALT);
        BOOST_REQUIRE(!tracker.AddToSet(peer_id, wtxid).has_value());
    }
    tracker.RemoveFromSets({wtxid});
    {
        LOCK(tracker.m_txreconciliation_mutex);
        for (auto peer_id : {peer_id0, peer_id1}) {
            const auto& state{std::get<TxReconciliationState>(tracker.m_states.at(peer_id))};
            BOOST_CHECK(state.m_local_set.empty());
            BOOST_CHECK(state.m_short_id_mapping.empty());
        }
    }

    // A transaction we already sent a sketch of is kept in the snapshot, so that it keeps matching
    // the sketch, but it is not announced when the round is finalized
    AddRegisteredPeer(tracker, peer_id2, /*is_peer_inbound=*/true, /*local_salt=*/frc.rand64(), REMOTE_SALT);
    const auto sketched_txs{AddTxsToReconSet(tracker, peer_id2, 5, frc)};
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id2, /*peer_recon_set_size=*/5, Q_FORMATTED).has_value());
    std::vector<uint8_t> skdata;
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id2, skdata));
    BOOST_REQUIRE(!skdata.empty());

    tracker.RemoveFromSets({sketched_txs[0]});
    const auto announced{std::get<std::vector<Wtxid>>(tracker.HandleReconcilDiff(peer_id2, /*recon_result=*/false, /*remote_missing_short_ids=*/{}))};
    BOOST_CHECK(std::ranges::is_permutation(announced, std::span{sketched_txs}.subspan(1)));

    // Finalizing the round clears the flag, so that it does not affect later rounds
    LOCK(tracker.m_txreconciliation_mutex);
    BOOST_CHECK(std::get<TxReconciliationState>(tracker.m_states.at(peer_id2)).m_announced_while_reconciling.empty());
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

// When an inbound peer negotiates reconciliation with no slots left and none of the peers holding
// them is stale, one of those peers is evicted, selected as when we run out of inbound slots.
BOOST_FIXTURE_TEST_CASE(EvictInboundReconciliationPeerTest, TxReconciliationRelaySetup)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    FakeNodeClock clock{};
    auto& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    // Mirrors MaxInboundReconciliationPeers in net_processing.cpp. The regular eviction logic
    // protects up to 20 peers, so we need more than that for one to be evicted.
    const int slots{std::min(30, connman.GetMaxInboundFullRelay() / 3)};
    BOOST_REQUIRE_GT(slots, 20);

    NodeId id{0};
    std::vector<CNode*> slot_holders;
    slot_holders.reserve(slots);
    for (int i = 0; i < slots; ++i) slot_holders.push_back(&AddReconciliationPeer(id++));
    // Peers that do not reconcile with us are never evicted to make room. These are younger and
    // have a worse ping time than the slot holders, so among all inbound peers the regular logic
    // would pick one of them.
    for (CNode* node : slot_holders) node->m_min_ping_time = 1ms;
    clock += 1s;
    std::vector<CNode*> other_peers;
    other_peers.reserve(10);
    for (int i = 0; i < 10; ++i) other_peers.push_back(&AddInboundPeer(id++));
    const auto disconnected = [](const CNode* node) { return node->fDisconnect.load(); };
    BOOST_REQUIRE(std::ranges::none_of(slot_holders, disconnected));

    clock += 1s;
    const CNode& new_peer{AddReconciliationPeer(id++)};
    BOOST_CHECK(!new_peer.fDisconnect);
    BOOST_CHECK_EQUAL(std::ranges::count_if(slot_holders, disconnected), 1);
    BOOST_CHECK(std::ranges::none_of(other_peers, disconnected));
}

BOOST_AUTO_TEST_CASE(InitiateReconciliationRequestTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    FastRandomContext frc{/*fDeterministic=*/true};

    // We cannot initiate a reconciliation with a peer that is not registered, or just pre-registered
    BOOST_REQUIRE_EQUAL(std::get<ReconciliationError>(tracker.InitiateReconciliationRequest(peer_id0)), ReconciliationError::NOT_FOUND);
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(std::get<ReconciliationError>(tracker.InitiateReconciliationRequest(peer_id0)), ReconciliationError::NOT_FOUND);

    // The request carries the size of our set for the peer (empty here) and q. BIP-330 requires q
    // to be rounded up when formatted: 0.25 * 32767 = 8191.75
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/false, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    auto [local_set_size, local_q_formatted] = std::get<ReconCoefficients>(tracker.InitiateReconciliationRequest(peer_id0));
    BOOST_REQUIRE_EQUAL(local_set_size, 0);
    BOOST_REQUIRE_EQUAL(local_q_formatted, 8192);

    // A new reconciliation cannot be initiated until the ongoing one is completed
    BOOST_REQUIRE_EQUAL(std::get<ReconciliationError>(tracker.InitiateReconciliationRequest(peer_id0)), ReconciliationError::WRONG_PHASE);

    // We don't initiate reconciliations with inbound peers
    NodeId peer_id1 = 1;
    AddRegisteredPeer(tracker, peer_id1, /*is_peer_inbound=*/true);
    BOOST_REQUIRE_EQUAL(std::get<ReconciliationError>(tracker.InitiateReconciliationRequest(peer_id1)), ReconciliationError::WRONG_ROLE);

    // The set size is the number of transactions we have for the peer
    NodeId peer_id2 = 2;
    AddRegisteredPeer(tracker, peer_id2, /*is_peer_inbound=*/false);
    AddTxsToReconSet(tracker, peer_id2, 10, frc);
    std::tie(local_set_size, local_q_formatted) = std::get<ReconCoefficients>(tracker.InitiateReconciliationRequest(peer_id2));
    BOOST_REQUIRE_EQUAL(local_set_size, 10);
}

BOOST_AUTO_TEST_CASE(HandleReconciliationRequestTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;

    // We cannot handle a request from a peer that is not registered, or just pre-registered
    BOOST_REQUIRE_EQUAL(tracker.HandleReconciliationRequest(peer_id0, 0, Q_FORMATTED).value(), ReconciliationError::NOT_FOUND);
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(tracker.HandleReconciliationRequest(peer_id0, 0, Q_FORMATTED).value(), ReconciliationError::NOT_FOUND);

    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, 0, Q_FORMATTED).has_value());

    // A peer cannot request a new reconciliation until the ongoing one is completed
    BOOST_REQUIRE_EQUAL(tracker.HandleReconciliationRequest(peer_id0, 0, Q_FORMATTED).value(), ReconciliationError::WRONG_PHASE);

    // That does not keep other peers from requesting one
    NodeId peer_id1 = 1;
    AddRegisteredPeer(tracker, peer_id1, /*is_peer_inbound=*/true);
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id1, 0, Q_FORMATTED).has_value());

    // Outbound peers cannot request reconciliations, since we are the initiator
    NodeId peer_id2 = 2;
    AddRegisteredPeer(tracker, peer_id2, /*is_peer_inbound=*/false);
    BOOST_REQUIRE_EQUAL(tracker.HandleReconciliationRequest(peer_id2, 0, Q_FORMATTED).value(), ReconciliationError::WRONG_ROLE);

    // BIP-330 sets no upper bound on q, so any value is accepted
    NodeId peer_id3 = 3;
    AddRegisteredPeer(tracker, peer_id3, /*is_peer_inbound=*/true);
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id3, /*peer_recon_set_size=*/0, /*peer_q=*/std::numeric_limits<uint16_t>::max()).has_value());
}

// The set size a peer claims only feeds our estimate of the sketch capacity, and is capped at
// MAX_RECONSET_SIZE: claiming more must not make us send a bigger sketch.
BOOST_AUTO_TEST_CASE(HandleReconciliationRequestClampsSetSizeTest)
{
    // The capacity of the sketch we respond with to a request claiming the given set size
    const auto responded_capacity = [&](uint16_t claimed_set_size) {
        TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
        NodeId peer_id0 = 0;
        AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true);
        AddTxsToReconSet(tracker, peer_id0, 10, m_rng);
        BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, claimed_set_size, Q_FORMATTED).has_value());
        std::vector<uint8_t> skdata;
        BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
        return skdata.size() / BYTES_PER_SKETCH_CAPACITY;
    };

    BOOST_CHECK_EQUAL(responded_capacity(std::numeric_limits<uint16_t>::max()),
                      responded_capacity(static_cast<uint16_t>(MAX_RECONSET_SIZE)));
}

// The peer chooses q, and a larger q gets a larger sketch, up to MAX_SKETCH_CAPACITY. That way a
// peer applying the same limit never truncates our sketches.
BOOST_AUTO_TEST_CASE(EstimatedSketchCapacityTest)
{
    // The capacity of the sketch we respond with when both sets have set_size transactions
    const auto responded_capacity = [&](size_t set_size, uint16_t q) {
        TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
        NodeId peer_id0 = 0;
        AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true);
        AddTxsToReconSet(tracker, peer_id0, set_size, m_rng);
        BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, static_cast<uint16_t>(set_size), q).has_value());
        std::vector<uint8_t> skdata;
        BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
        return skdata.size() / BYTES_PER_SKETCH_CAPACITY;
    };

    // The estimate is 1 + q * set_size
    BOOST_CHECK_EQUAL(responded_capacity(10, /*q=*/Q_PRECISION), 11);
    BOOST_CHECK_EQUAL(responded_capacity(10, /*q=*/2 * Q_PRECISION), 21);
    // With full sets, q = 1 reaches the limit and anything above is capped at it
    BOOST_CHECK_EQUAL(responded_capacity(MAX_RECONSET_SIZE, /*q=*/Q_PRECISION), MAX_SKETCH_CAPACITY);
    BOOST_CHECK_EQUAL(responded_capacity(MAX_RECONSET_SIZE, /*q=*/std::numeric_limits<uint16_t>::max()), MAX_SKETCH_CAPACITY);
}

BOOST_AUTO_TEST_CASE(ShouldRespondToReconciliationRequestTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    FastRandomContext frc{/*fDeterministic=*/true};
    std::vector<uint8_t> skdata;

    // We don't respond to a peer that is not registered, or just pre-registered
    BOOST_REQUIRE(!tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE(!tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));

    // Nor to one that has not sent a request
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(!tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));

    // We respond to a request once. The sketch is empty if we have no transactions for the peer...
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, /*peer_recon_set_size=*/10, Q_FORMATTED).has_value());
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
    BOOST_REQUIRE(skdata.empty());
    BOOST_REQUIRE(!tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));

    // ... or if the peer has none for us
    NodeId peer_id1 = 1;
    AddRegisteredPeer(tracker, peer_id1, /*is_peer_inbound=*/true);
    AddTxsToReconSet(tracker, peer_id1, 1, frc);
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id1, /*peer_recon_set_size=*/0, Q_FORMATTED).has_value());
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id1, skdata));
    BOOST_REQUIRE(skdata.empty());

    // With transactions on both sides, we respond with a sketch
    NodeId peer_id2 = 2;
    AddRegisteredPeer(tracker, peer_id2, /*is_peer_inbound=*/true);
    AddTxsToReconSet(tracker, peer_id2, 1, frc);
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id2, /*peer_recon_set_size=*/10, Q_FORMATTED).has_value());
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id2, skdata));
    BOOST_REQUIRE(!skdata.empty());

    // We don't respond to outbound peers, since we are the initiator
    NodeId peer_id3 = 3;
    AddRegisteredPeer(tracker, peer_id3, /*is_peer_inbound=*/false);
    BOOST_REQUIRE(!tracker.ShouldRespondToReconciliationRequest(peer_id3, skdata));
}

BOOST_AUTO_TEST_CASE(HandleSketchBasicFlowTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    const auto handle_sketch_error = [&] { return std::get<ReconciliationError>(tracker.HandleSketch(peer_id0, /*skdata=*/{})); };

    // We cannot handle a sketch from a peer that is not registered, or just pre-registered
    BOOST_REQUIRE_EQUAL(handle_sketch_error(), ReconciliationError::NOT_FOUND);
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(handle_sketch_error(), ReconciliationError::NOT_FOUND);

    // Nor from one we have not requested a reconciliation from
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/false, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE_EQUAL(handle_sketch_error(), ReconciliationError::WRONG_PHASE);
    BOOST_REQUIRE(std::holds_alternative<ReconCoefficients>(tracker.InitiateReconciliationRequest(peer_id0)));
    BOOST_REQUIRE(std::holds_alternative<HandleSketchResult>(tracker.HandleSketch(peer_id0, /*skdata=*/{})));

    // Handling the sketch completes the round, so a second one is out of place
    BOOST_REQUIRE_EQUAL(handle_sketch_error(), ReconciliationError::WRONG_PHASE);

    // Inbound peers cannot send us sketches, since they are the initiator
    tracker.ForgetPeer(peer_id0);
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true);
    BOOST_REQUIRE_EQUAL(handle_sketch_error(), ReconciliationError::WRONG_ROLE);

    // We cannot handle a sketch from a forgotten peer
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(handle_sketch_error(), ReconciliationError::NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(HandleSketchTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    FastRandomContext frc{/*fDeterministic=*/true};
    // Fixed salts, so that we can compute the short ids the tracker uses
    const uint64_t local_salt{1}, remote_salt{2};
    const TxReconciliationState state{StateForSalts(local_salt, remote_salt)};
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/false, local_salt, remote_salt);

    // Start a round with n transactions in our set for the peer, which are returned
    const auto start_round = [&](size_t n) {
        BOOST_REQUIRE(std::holds_alternative<ReconCoefficients>(tracker.InitiateReconciliationRequest(peer_id0)));
        return AddTxsToReconSet(tracker, peer_id0, n, frc);
    };
    const auto random_short_id = [&] { return state.ComputeShortID(Wtxid::FromUint256(frc.rand256())); };

    // If we have no transactions for the peer there is nothing to reconcile. The round fails, so
    // that the peer announces all of theirs.
    start_round(0);
    auto result = std::get<HandleSketchResult>(tracker.HandleSketch(peer_id0, std::vector<uint8_t>(BYTES_PER_SKETCH_CAPACITY, 0)));
    BOOST_REQUIRE(!result.m_succeeded);
    BOOST_REQUIRE(result.m_txs_to_announce.empty());
    BOOST_REQUIRE(result.m_txs_to_request.empty());

    // It also fails if the peer's sketch is empty, in which case we announce all of ours
    auto our_txs{start_round(10)};
    result = std::get<HandleSketchResult>(tracker.HandleSketch(peer_id0, /*skdata=*/{}));
    BOOST_REQUIRE(!result.m_succeeded);
    BOOST_REQUIRE(std::ranges::is_permutation(result.m_txs_to_announce, our_txs));
    BOOST_REQUIRE(result.m_txs_to_request.empty());

    // A sketch whose size is not a multiple of the element size is malformed
    our_txs = start_round(10);
    BOOST_REQUIRE_EQUAL(std::get<ReconciliationError>(tracker.HandleSketch(peer_id0, std::vector<uint8_t>(BYTES_PER_SKETCH_CAPACITY + 1, 0))),
                        ReconciliationError::PROTOCOL_VIOLATION);

    // Otherwise we decode the difference between the sketch and our set. The peer has half of our
    // transactions, and as many that we don't have: we announce the rest of ours and request theirs
    Minisketch sketch{MakeMinisketch32(minisketch_compute_capacity(RECON_FIELD_SIZE, our_txs.size(), RECON_FALSE_POSITIVE_COEF))};
    std::vector<Wtxid> expected_announcements;
    std::vector<uint32_t> expected_requests;
    for (size_t i = 0; i < our_txs.size(); ++i) {
        if (i % 2 == 0) {
            sketch.Add(state.ComputeShortID(our_txs[i]));
        } else {
            expected_announcements.push_back(our_txs[i]);
            expected_requests.push_back(random_short_id());
            sketch.Add(expected_requests.back());
        }
    }
    result = std::get<HandleSketchResult>(tracker.HandleSketch(peer_id0, sketch.Serialize()));
    BOOST_REQUIRE(result.m_succeeded);
    BOOST_REQUIRE(std::ranges::is_permutation(result.m_txs_to_announce, expected_announcements));
    BOOST_REQUIRE(std::ranges::is_permutation(result.m_txs_to_request, expected_requests));

    // If the difference is over the capacity of the sketch, decoding fails and we announce all of ours
    our_txs = start_round(10);
    Minisketch small_sketch{MakeMinisketch32(our_txs.size())};
    for (size_t i = 0; i < our_txs.size(); ++i) small_sketch.Add(random_short_id());
    result = std::get<HandleSketchResult>(tracker.HandleSketch(peer_id0, small_sketch.Serialize()));
    BOOST_REQUIRE(!result.m_succeeded);
    BOOST_REQUIRE(std::ranges::is_permutation(result.m_txs_to_announce, our_txs));
    BOOST_REQUIRE(result.m_txs_to_request.empty());
}

// BIP-330 sets no limit on the capacity of a sketch, but the cost of decoding grows with it. We
// only decode the first MAX_SKETCH_CAPACITY elements, which are a valid sketch over the same set.
BOOST_AUTO_TEST_CASE(HandleSketchOverMaxCapacityTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    FastRandomContext frc{/*fDeterministic=*/true};
    const uint64_t local_salt{1}, remote_salt{2};
    const TxReconciliationState state{StateForSalts(local_salt, remote_salt)};
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/false, local_salt, remote_salt);

    // Handle a sketch over the maximum capacity, holding n transactions that we don't have, while
    // we have one for the peer
    const auto handle_sketch = [&](size_t n) {
        BOOST_REQUIRE(std::holds_alternative<ReconCoefficients>(tracker.InitiateReconciliationRequest(peer_id0)));
        const auto our_txs{AddTxsToReconSet(tracker, peer_id0, 1, frc)};
        Minisketch sketch{MakeMinisketch32(MAX_SKETCH_CAPACITY + 100)};
        for (size_t i = 0; i < n; ++i) sketch.Add(state.ComputeShortID(Wtxid::FromUint256(frc.rand256())));
        const auto result{std::get<HandleSketchResult>(tracker.HandleSketch(peer_id0, sketch.Serialize()))};
        BOOST_REQUIRE(result.m_txs_to_announce == our_txs);
        return result;
    };

    // A difference that fits in MAX_SKETCH_CAPACITY is decoded
    auto result{handle_sketch(1)};
    BOOST_REQUIRE(result.m_succeeded);
    BOOST_REQUIRE_EQUAL(result.m_txs_to_request.size(), 1U);

    // One that only fits in the capacity of the sketch we received is not, so the round fails
    result = handle_sketch(MAX_SKETCH_CAPACITY + 50);
    BOOST_REQUIRE(!result.m_succeeded);
    BOOST_REQUIRE(result.m_txs_to_request.empty());
}

// A peer can only ask for short ids it learned from the sketch we sent, so it cannot ask for more
// of them than the capacity of that sketch.
BOOST_AUTO_TEST_CASE(HandleReconcilDiffBoundsShortIDsTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    const uint64_t local_salt{2}, remote_salt{1};
    const TxReconciliationState state{StateForSalts(local_salt, remote_salt)};

    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true, local_salt, remote_salt);
    const auto added_txs{AddTxsToReconSet(tracker, peer_id0, 10, m_rng)};
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, /*peer_recon_set_size=*/10, Q_FORMATTED).has_value());
    std::vector<uint8_t> skdata;
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
    const size_t sketch_capacity{skdata.size() / BYTES_PER_SKETCH_CAPACITY};
    BOOST_REQUIRE(sketch_capacity > 1);

    const uint32_t short_id{state.ComputeShortID(added_txs[0])};
    BOOST_CHECK_EQUAL(std::get<ReconciliationError>(tracker.HandleReconcilDiff(peer_id0, /*recon_result=*/true, std::vector<uint32_t>(sketch_capacity + 1, short_id))),
                      ReconciliationError::PROTOCOL_VIOLATION);

    // Within the bound, a repeated short id is only announced once
    const auto announced{std::get<std::vector<Wtxid>>(tracker.HandleReconcilDiff(peer_id0, /*recon_result=*/true, std::vector<uint32_t>(sketch_capacity, short_id)))};
    BOOST_CHECK(announced == std::vector<Wtxid>{added_txs[0]});
}

// If we sent an empty sketch (one of the sets was empty), the peer cannot have decoded anything
BOOST_AUTO_TEST_CASE(HandleReconcilDiffEmptySketchTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true);
    const auto added_txs{AddTxsToReconSet(tracker, peer_id0, 10, m_rng)};
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, /*peer_recon_set_size=*/0, Q_FORMATTED).has_value());
    std::vector<uint8_t> skdata;
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
    BOOST_REQUIRE(skdata.empty());

    // So claiming success, or asking for a transaction, is a protocol violation
    BOOST_CHECK_EQUAL(std::get<ReconciliationError>(tracker.HandleReconcilDiff(peer_id0, /*recon_result=*/true, /*remote_missing_short_ids=*/{})),
                      ReconciliationError::PROTOCOL_VIOLATION);
    BOOST_CHECK_EQUAL(std::get<ReconciliationError>(tracker.HandleReconcilDiff(peer_id0, /*recon_result=*/false, /*remote_missing_short_ids=*/{1})),
                      ReconciliationError::PROTOCOL_VIOLATION);

    // The peer is expected to report a failure, on which we announce everything we had for it
    const auto announced{std::get<std::vector<Wtxid>>(tracker.HandleReconcilDiff(peer_id0, /*recon_result=*/false, /*remote_missing_short_ids=*/{}))};
    BOOST_CHECK(std::ranges::is_permutation(announced, added_txs));
}

BOOST_AUTO_TEST_CASE(HandleReconcilDiffBasicFlowTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    std::vector<uint8_t> skdata;
    const auto handle_diff = [&] { return tracker.HandleReconcilDiff(peer_id0, /*recon_result=*/false, /*remote_missing_short_ids=*/{}); };
    const auto handle_diff_error = [&] { return std::get<ReconciliationError>(handle_diff()); };

    // We cannot handle a diff from a peer that is not registered, or just pre-registered
    BOOST_REQUIRE_EQUAL(handle_diff_error(), ReconciliationError::NOT_FOUND);
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(handle_diff_error(), ReconciliationError::NOT_FOUND);

    // Nor before we have responded to a request from it
    BOOST_REQUIRE(!tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE_EQUAL(handle_diff_error(), ReconciliationError::WRONG_PHASE);
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, /*peer_recon_set_size=*/10, Q_FORMATTED).has_value());
    BOOST_REQUIRE_EQUAL(handle_diff_error(), ReconciliationError::WRONG_PHASE);
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
    BOOST_REQUIRE(std::holds_alternative<std::vector<Wtxid>>(handle_diff()));

    // Handling the diff completes the round, so a second one is out of place
    BOOST_REQUIRE_EQUAL(handle_diff_error(), ReconciliationError::WRONG_PHASE);

    // Outbound peers cannot send us diffs, since we are the initiator
    tracker.ForgetPeer(peer_id0);
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/false);
    BOOST_REQUIRE_EQUAL(handle_diff_error(), ReconciliationError::WRONG_ROLE);

    // We cannot handle a diff from a forgotten peer
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(handle_diff_error(), ReconciliationError::NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(HandleReconcilDiffTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    FastRandomContext frc{/*fDeterministic=*/true};
    // Fixed salts, so that we can compute the short ids the tracker uses
    const uint64_t local_salt{1}, remote_salt{2};
    const TxReconciliationState state{StateForSalts(local_salt, remote_salt)};
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true, local_salt, remote_salt);

    // Add n transactions to our set for the peer (which are returned), and take it through a
    // request claiming the given set size and our response to it
    const auto respond_to_request = [&](size_t n, uint16_t peer_set_size) {
        const auto txs{AddTxsToReconSet(tracker, peer_id0, n, frc)};
        BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, peer_set_size, Q_FORMATTED).has_value());
        std::vector<uint8_t> skdata;
        BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
        return txs;
    };
    const auto handle_diff = [&](bool recon_result, const std::vector<uint32_t>& short_ids) {
        return std::get<std::vector<Wtxid>>(tracker.HandleReconcilDiff(peer_id0, recon_result, short_ids));
    };

    // If neither side has transactions, there is nothing to announce
    respond_to_request(0, /*peer_set_size=*/0);
    BOOST_REQUIRE(handle_diff(/*recon_result=*/false, {}).empty());

    // If the round fails, we announce every transaction we had for the peer
    auto our_txs{respond_to_request(20, /*peer_set_size=*/0)};
    BOOST_REQUIRE(std::ranges::is_permutation(handle_diff(/*recon_result=*/false, {}), our_txs));

    // If it succeeds, we announce the ones the peer asks for
    our_txs = respond_to_request(20, /*peer_set_size=*/1);
    std::vector<Wtxid> asked_txs;
    std::vector<uint32_t> asked_short_ids;
    for (size_t i = 0; i < our_txs.size(); i += 2) {
        asked_txs.push_back(our_txs[i]);
        asked_short_ids.push_back(state.ComputeShortID(our_txs[i]));
    }
    BOOST_REQUIRE(std::ranges::is_permutation(handle_diff(/*recon_result=*/true, asked_short_ids), asked_txs));

    // Transactions added after we sent the sketch are not part of the round: they are not
    // announced, even if asked for, but kept for the next round
    respond_to_request(20, /*peer_set_size=*/1);
    const auto late_txs{AddTxsToReconSet(tracker, peer_id0, 5, frc)};
    BOOST_REQUIRE(handle_diff(/*recon_result=*/true, {state.ComputeShortID(late_txs[0])}).empty());
    respond_to_request(0, /*peer_set_size=*/1);
    BOOST_REQUIRE(std::ranges::is_permutation(handle_diff(/*recon_result=*/false, {}), late_txs));

    // A transaction the peer announces to us after we sent the sketch stays in the snapshot the
    // sketch was computed from, but is not announced back
    our_txs = respond_to_request(20, /*peer_set_size=*/1);
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, our_txs[0]));
    BOOST_REQUIRE(std::ranges::is_permutation(handle_diff(/*recon_result=*/false, {}), std::vector<Wtxid>(our_txs.begin() + 1, our_txs.end())));
}

BOOST_AUTO_TEST_CASE(GetStalestInboundPeerTest)
{
    FakeNodeClock clock{};
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0, peer_id1 = 1, outbound_peer = 2, pre_registered_peer = 3;
    const std::set<NodeId> peers{peer_id0, peer_id1, outbound_peer, pre_registered_peer};
    const auto stalest = [&](const std::set<NodeId>& among) { return tracker.GetStalestInboundPeer(among, GetTime<std::chrono::microseconds>()); };
    const auto timeout{std::chrono::duration_cast<std::chrono::seconds>(INBOUND_RECON_STALE_TIMEOUT)};

    // Two inbound peers register a second apart
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true);
    clock += 1s;
    AddRegisteredPeer(tracker, peer_id1, /*is_peer_inbound=*/true);
    AddRegisteredPeer(tracker, outbound_peer, /*is_peer_inbound=*/false);
    tracker.PreRegisterPeer(pre_registered_peer);

    // A peer is not stale until more than INBOUND_RECON_STALE_TIMEOUT has passed since it registered
    clock += timeout - 1s;
    BOOST_CHECK(!stalest(peers));
    clock += 1s;
    BOOST_CHECK(stalest(peers) == peer_id0);
    // Only the given peers are considered
    BOOST_CHECK(!stalest({peer_id1, outbound_peer}));

    // With both stale, the one that has gone the longest without reconciling is picked
    clock += 1s;
    BOOST_CHECK(stalest(peers) == peer_id0);

    // Completing a round counts as progress, even if it fails
    BOOST_REQUIRE(!tracker.HandleReconciliationRequest(peer_id0, /*peer_recon_set_size=*/0, Q_FORMATTED).has_value());
    std::vector<uint8_t> skdata;
    BOOST_REQUIRE(tracker.ShouldRespondToReconciliationRequest(peer_id0, skdata));
    BOOST_CHECK(stalest(peers) == peer_id0);
    BOOST_REQUIRE(std::holds_alternative<std::vector<Wtxid>>(tracker.HandleReconcilDiff(peer_id0, /*recon_result=*/false, /*remote_missing_short_ids=*/{})));
    BOOST_CHECK(stalest(peers) == peer_id1);

    // Peers we initiate with (outbound) and peers that are not registered are never picked
    clock += 2 * timeout;
    BOOST_CHECK(!stalest({outbound_peer, pre_registered_peer, /*unknown peer*/ 4}));
}

BOOST_AUTO_TEST_SUITE_END()
