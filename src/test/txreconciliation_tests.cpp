// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/txreconciliation.h>
#include <node/txreconciliation_impl.h>

#include <test/util/common.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

using namespace node;

BOOST_FIXTURE_TEST_SUITE(txreconciliation_tests, BasicTestingSetup)

constexpr uint64_t REMOTE_SALT = 0;

// A pair of wtxids whose short ids collide when the salts are 1 and 2
const Wtxid COLLIDING_WTXID{Wtxid::FromUint256(uint256("fdfb332e93ecd3b28835f51f9d999278dba2c10fb45611229a17136a00a4d3c9"))};
const Wtxid COLLIDING_WTXID_2{Wtxid::FromUint256(uint256("8f16f117d30b68c6fcdd1ee033d2b4f8aba719088e5aff78c8f9536aeb1388b4"))};

// Add n random wtxids to a peer's reconciliation set (skipping short id collisions), and return them
template <typename Tracker>
std::vector<Wtxid> AddTxsToReconSet(Tracker& tracker, NodeId peer_id, size_t n, FastRandomContext& rng)
{
    std::vector<Wtxid> added_txs;
    while (added_txs.size() < n) {
        const auto wtxid{Wtxid::FromUint256(rng.rand256())};
        if (tracker.AddToSet(peer_id, wtxid).has_value()) added_txs.push_back(wtxid);
    }
    return added_txs;
}

// Take a peer through the whole registration
void AddRegisteredPeer(TxReconciliationTracker& tracker, NodeId peer_id, bool is_peer_inbound)
{
    tracker.PreRegisterPeer(peer_id);
    BOOST_REQUIRE(tracker.RegisterPeer(peer_id, is_peer_inbound, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
}

// Same, choosing both salts
void AddRegisteredPeer(TxReconciliationTrackerImpl& tracker, NodeId peer_id, bool is_peer_inbound, uint64_t local_salt, uint64_t remote_salt)
{
    tracker.PreRegisterPeer(peer_id, local_salt);
    BOOST_REQUIRE(tracker.RegisterPeer(peer_id, is_peer_inbound, TXRECONCILIATION_VERSION, remote_salt).has_value());
}

BOOST_AUTO_TEST_CASE(RegisterPeerTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);

    // Prepare a peer for reconciliation.
    tracker.PreRegisterPeer(0);

    // Invalid version.
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(/*peer_id=*/0, /*is_peer_inbound=*/true,
                                           /*peer_recon_version=*/0, REMOTE_SALT).error(),
                      ReconciliationError::PROTOCOL_VIOLATION);

    // Valid registration (inbound and outbound peers).
    BOOST_REQUIRE(!tracker.IsPeerRegistered(0));
    BOOST_REQUIRE(tracker.RegisterPeer(0, true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(0));
    BOOST_REQUIRE(!tracker.IsPeerRegistered(1));
    tracker.PreRegisterPeer(1);
    BOOST_REQUIRE(tracker.RegisterPeer(1, false, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(1));

    // Reconciliation version is higher than ours, should be able to register.
    BOOST_REQUIRE(!tracker.IsPeerRegistered(2));
    tracker.PreRegisterPeer(2);
    BOOST_REQUIRE(tracker.RegisterPeer(2, true, TXRECONCILIATION_VERSION+1, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(2));

    // Try registering for the second time.
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(1, false, TXRECONCILIATION_VERSION, REMOTE_SALT).error(), ReconciliationError::ALREADY_REGISTERED);

    // Do not register if there were no pre-registration for the peer.
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(100, true, TXRECONCILIATION_VERSION, REMOTE_SALT).error(), ReconciliationError::NOT_FOUND);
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

    BOOST_REQUIRE(tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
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
    BOOST_REQUIRE_EQUAL(tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).error(), ReconciliationError::NOT_FOUND);

    // Removing peer after it is registered works.
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));
    BOOST_REQUIRE(tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.IsPeerRegistered(peer_id0));
    // Removing a non-existing peer does nothing, and leaves other peers alone
    tracker.ForgetPeer(/*peer_id=*/1);
    BOOST_REQUIRE(tracker.IsPeerRegistered(peer_id0));
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE(!tracker.IsPeerRegistered(peer_id0));
}

BOOST_AUTO_TEST_CASE(AddToSetTest)
{
    TxReconciliationTracker tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    FastRandomContext frc{/*fDeterministic=*/true};
    const Wtxid wtxid{Wtxid::FromUint256(frc.rand256())};

    // Adding to the set of a peer that is not registered, or just pre-registered, fails
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id0, wtxid).error().m_reason, ReconciliationError::NOT_FOUND);
    tracker.PreRegisterPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id0, wtxid).error().m_reason, ReconciliationError::NOT_FOUND);

    // Once the peer is registered, it works
    BOOST_REQUIRE(tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, REMOTE_SALT).has_value());
    BOOST_REQUIRE(tracker.AddToSet(peer_id0, wtxid).has_value());

    // And it fails again once the peer is forgotten
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id0, wtxid).error().m_reason, ReconciliationError::NOT_FOUND);

    // The set can be filled up to MAX_RECONSET_SIZE
    NodeId peer_id1 = 1;
    AddRegisteredPeer(tracker, peer_id1, /*is_peer_inbound=*/true);
    const auto added_txs{AddTxsToReconSet(tracker, peer_id1, MAX_RECONSET_SIZE, frc)};
    BOOST_REQUIRE_EQUAL(tracker.AddToSet(peer_id1, Wtxid::FromUint256(frc.rand256())).error().m_reason, ReconciliationError::FULL_RECON_SET);

    // Adding a transaction that is already in the set is not an error, even if the set is full
    BOOST_REQUIRE(tracker.AddToSet(peer_id1, added_txs.back()).has_value());
}

BOOST_AUTO_TEST_CASE(AddToSetCollisionTest)
{
    TxReconciliationTrackerImpl tracker(TXRECONCILIATION_VERSION);
    NodeId peer_id0 = 0;
    AddRegisteredPeer(tracker, peer_id0, /*is_peer_inbound=*/true, /*local_salt=*/1, /*remote_salt=*/2);

    // Adding a transaction whose short id collides with one in the set fails, reporting the latter
    BOOST_REQUIRE(tracker.AddToSet(peer_id0, COLLIDING_WTXID).has_value());
    const auto error{tracker.AddToSet(peer_id0, COLLIDING_WTXID_2).error()};
    BOOST_REQUIRE_EQUAL(error.m_reason, ReconciliationError::SHORTID_COLLISION);
    BOOST_REQUIRE_EQUAL(*error.m_collision, COLLIDING_WTXID);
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
    tracker.PreRegisterPeer(peer_id0, /*local_salt=*/1);
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));

    // Once the peer is registered, only a transaction that is in the set can be removed, and only once
    BOOST_REQUIRE(tracker.RegisterPeer(peer_id0, /*is_peer_inbound=*/true, TXRECONCILIATION_VERSION, /*remote_salt=*/2).has_value());
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));
    BOOST_REQUIRE(tracker.AddToSet(peer_id0, wtxid).has_value());
    BOOST_REQUIRE(tracker.TryRemovingFromSet(peer_id0, wtxid));
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));

    // Removing a transaction that is not in the set fails, even if its short id matches one that
    // is. The one in the set keeps its short id, so adding the other is still reported as a collision.
    BOOST_REQUIRE(tracker.AddToSet(peer_id0, wtxid).has_value());
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, collision));
    const auto error{tracker.AddToSet(peer_id0, collision).error()};
    BOOST_REQUIRE_EQUAL(error.m_reason, ReconciliationError::SHORTID_COLLISION);
    BOOST_REQUIRE_EQUAL(*error.m_collision, wtxid);

    // Removing fails once the peer is forgotten
    tracker.ForgetPeer(peer_id0);
    BOOST_REQUIRE(!tracker.TryRemovingFromSet(peer_id0, wtxid));
}

BOOST_AUTO_TEST_SUITE_END()
