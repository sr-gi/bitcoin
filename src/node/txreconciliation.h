// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_TXRECONCILIATION_H
#define BITCOIN_NODE_TXRECONCILIATION_H

#include <net_types.h>
#include <primitives/transaction_identifier.h>
#include <util/check.h>
#include <util/not_null.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <variant>
#include <vector>

namespace node {
class TxReconciliationTrackerImpl;

/** Supported transaction reconciliation protocol version */
inline constexpr uint32_t TXRECONCILIATION_VERSION{1};

enum class ReconciliationError
{
    NOT_FOUND,
    ALREADY_REGISTERED,
    WRONG_PHASE,
    WRONG_ROLE,
    FULL_RECON_SET,
    SHORTID_COLLISION,
    PROTOCOL_VIOLATION,
};

class AddToSetError
{
public:
    ReconciliationError m_error;
    std::optional<Wtxid> m_collision;

    Wtxid GetCollision() const
    {
        Assume(m_collision.has_value());
        return m_collision.value();
    }

    explicit AddToSetError(ReconciliationError error) : m_error(error), m_collision(std::nullopt) {}
    explicit AddToSetError(ReconciliationError error, Wtxid collision) : m_error(error), m_collision(std::optional(collision)) {}
};

class HandleSketchResult
{
public:
    std::vector<uint32_t> m_txs_to_request;
    std::vector<Wtxid> m_txs_to_announce;
    bool m_succeeded;

    explicit HandleSketchResult(const std::vector<uint32_t>& txs_to_request, const std::vector<Wtxid>& txs_to_announce, bool succeeded)
        : m_txs_to_request(txs_to_request), m_txs_to_announce(txs_to_announce), m_succeeded(succeeded) {}
};

using ReconCoefficients = std::pair<uint16_t, uint16_t>;

/**
 * Transaction reconciliation is a way for nodes to efficiently announce transactions.
 * This class keeps track of all txreconciliation-related communications with the peers.
 * The high-level protocol is:
 * 0.  txreconciliation protocol handshake.
 * 1.  Once we receive a new transaction, add it to the set instead of announcing immediately.
 * 2.  At regular intervals, a txreconciliation initiator requests a sketch from a peer, where a
 *     sketch is a compressed representation of short form IDs of the transactions in their set.
 * 3.  Once the initiator received a sketch from the peer, the initiator computes a local sketch,
 *     and combines the two sketches to attempt finding the difference in *sets*.
 * 4a. If the difference was not larger than estimated, see SUCCESS below.
 * 4b. If the difference was larger than estimated, see FAILURE below. Unlike BIP-330, there is no
 *     extension round: reconciliation is a fallback to fanout, so a failure falls back to
 *     announcing everything.
 *
 * SUCCESS. The initiator knows the full symmetrical difference and can request what the initiator
 *          is missing and announce to the peer what the peer is missing.
 *
 * FAILURE. The initiator notifies the peer about the failure and announces all transactions from
 *          the corresponding set. Once the peer received the failure notification, the peer
 *          announces all transactions from their set.

 * This is a modification of the Erlay protocol (https://arxiv.org/abs/1905.10518) with an extra
 * INV exchange round (motivated in BIP-330), and with no bisection or sketch extension.
 */
class TxReconciliationTracker {
    const util::NotNullUniquePtr<TxReconciliationTrackerImpl> m_impl;

public:
    explicit TxReconciliationTracker(uint32_t recon_version);
    ~TxReconciliationTracker();

    /**
     * Step 0. Generates initial part of the state (salt) required to reconcile txs with the peer.
     * The salt is used for short ID computation required for txreconciliation.
     * The function returns the salt.
     * A peer can't participate in future txreconciliations without this call.
     * This function must be called only once per peer.
     */
    uint64_t PreRegisterPeer(NodeId peer_id);

    /**
     * Step 0. Once the peer agreed to reconcile txs with us, generate the state required to track
     * ongoing reconciliations. Must be called only after pre-registering the peer and only once.
     * Returns an error if the registering process fails for any reason, nullopt otherwise.
     */
    std::optional<ReconciliationError> RegisterPeer(NodeId peer_id, bool is_peer_inbound, uint32_t peer_recon_version, uint64_t remote_salt);

    /** Check if a peer is registered to reconcile transactions with us. */
    bool IsPeerRegistered(NodeId peer_id) const;

    /**
     * Step 0. Add a registered outbound peer to the queue of peers we initiate reconciliations
     * with. Must be called only once the connection is fully established (after VERACK):
     * peers are scheduled from SendMessages, which skips peers that have not completed the
     * handshake, so a queued pre-VERACK peer would block the queue for every other peer.
     * Returns whether the peer was queued (false if not registered, inbound, or already queued).
     */
    bool EnqueuePeer(NodeId peer_id);

    /**
     * Returns whether it's time to initiate reconciliation (Step 2) with a given peer, based on the
     * time passed since the last reconciliation and the reconciliation queue. The peer's turn is
     * taken even if its previous round is still pending: the shared timer is then not rescheduled, so
     * the next peer doesn't have to wait, and InitiateReconciliationRequest won't start a new round.
     */
    bool IsPeerNextToReconcileWith(NodeId peer_id, std::chrono::microseconds now);

    /**
     * Attempts to forget txreconciliation-related state of the peer (if we previously stored any).
     * After this, we won't be able to reconcile transactions with the peer.
     */
    void ForgetPeer(NodeId peer_id);

    /**
     * Among the given peers, find the inbound one that has gone the longest without completing a
     * reconciliation round (or since it registered, if it has completed none), as long as that
     * is more than INBOUND_RECON_STALE_TIMEOUT.
     */
    std::optional<NodeId> GetStalestInboundPeer(const std::set<NodeId>& peers, std::chrono::microseconds now) const;

    /**
     * Step 1. Add a to-be-announced transaction to the local reconciliation set of the target peer
     * so that it can be reconciled later.
     * Returns an error if the wtxid cannot be added to the set, nullopt otherwise.
     */
    std::optional<AddToSetError> AddToSet(NodeId peer_id, const Wtxid& wtxid);

    /**
     * Before Step 2, we might want to remove a wtxid from the reconciliation set, for example if
     * the peer just announced the transaction to us. Returns whether the wtxid was removed. If the
     * wtxid is in the snapshot of an ongoing round, it stays there (so the snapshot keeps matching
     * the sketch we sent) but won't be announced when the round is finalized.
     */
    bool TryRemovingFromSet(NodeId peer_id, const Wtxid& wtxid);

    /**
     * Remove transactions from every peer's reconciliation set, for example once they have left our
     * mempool and can no longer be served. Snapshots of an in-flight round are left untouched, so
     * they keep matching the sketch already sent.
     */
    void RemoveFromSets(const std::vector<Wtxid>& wtxids);

    /**
     * Step 2. Unless the peer hasn't finished a previous reconciliation round, this function will
     * return the details of our local state, which should be communicated to the peer so that they
     * better know what we need:
     * - size of our reconciliation set for the peer
     * - our q-coefficient with the peer, formatted to be transmitted as integer value
     */
    std::variant<ReconCoefficients, ReconciliationError> InitiateReconciliationRequest(NodeId peer_id);

    /**
     * Step 2. Record a reconciliation request with parameters to respond when its time.
     * If peer violates the protocol, returns an error so we can disconnect.
     */
    std::optional<ReconciliationError> HandleReconciliationRequest(NodeId peer_id, uint16_t peer_recon_set_size, uint16_t peer_q);

    /**
     * Step 2. Once it's time to respond to reconciliation requests, we construct a sketch from
     * the local reconciliation set, and send it to the initiator.
     * If the peer was not previously registered for reconciliations or the peers didn't request
     * to reconcile with us, return false.
     */
    bool ShouldRespondToReconciliationRequest(NodeId peer_id, std::vector<uint8_t>& skdata);

    /**
     * Step 3. Process a response to our reconciliation request.
     * Returns an error if the peer seems to violate the protocol.
     * Returns a structure containing data to request and announce, and a flag signaling
     * whether reconciliation succeeded or failed.
     */
    std::variant<HandleSketchResult, ReconciliationError> HandleSketch(NodeId peer_id, const std::vector<uint8_t>& skdata);

    /**
     * Step 4. Once we received a signal of reconciliation finalization with a given result from the
     * initiating peer, announce the following transactions:
     * - in case of a failure, all transactions we had for that peer
     * - in case of a success, transactions the peer asked for by short id (ask_shortids)
     * Return an error if the peer seems to violate the protocol.
     */
    std::variant<std::vector<Wtxid>, ReconciliationError> HandleReconcilDiff(NodeId peer_id, bool recon_result, const std::vector<uint32_t>& remote_missing_short_ids);
};
} // namespace node
#endif // BITCOIN_NODE_TXRECONCILIATION_H
