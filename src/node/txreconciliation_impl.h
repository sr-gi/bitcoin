// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_TXRECONCILIATION_IMPL_H
#define BITCOIN_NODE_TXRECONCILIATION_IMPL_H

#include <node/txreconciliation.h>

#include <crypto/siphash.h>
#include <hash.h>
#include <minisketch.h>
#include <net.h>
#include <primitives/transaction_identifier.h>
#include <sync.h>
#include <uint256.h>
#include <util/expected.h>
#include <util/hasher.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace node {
/**
 * A floating point coefficient q for estimating reconciliation set difference, and
 * the value used to convert it to integer for transmission purposes, as specified in BIP-330.
 */
inline constexpr double Q = 0.25;
inline constexpr uint16_t Q_PRECISION{(2 << 14) - 1};

/** The size of the field, used to compute sketches to reconcile transactions (see BIP-330). */
inline constexpr unsigned int RECON_FIELD_SIZE = 32;

/** Static salt component used to compute short txids for sketch construction, see BIP-330. */
inline const std::string RECON_STATIC_SALT = "Tx Relay Salting";
inline const HashWriter RECON_SALT_HASHER = TaggedHash(RECON_STATIC_SALT);

/**
 * Size in bytes of each unit of capacity in a serialized sketch, so a sketch's capacity can be
 * inferred from its serialized size.
 */
inline constexpr unsigned int BYTES_PER_SKETCH_CAPACITY = RECON_FIELD_SIZE / 8;

/**
 * It is possible that if sketch encodes more elements than the capacity, or
 * if it is constructed of random bytes, sketch decoding may "succeed",
 * but the result will be nonsense (false-positive decoding).
 * Given this coef, a false positive probability will be of 1 in 2**coef.
 */
inline constexpr unsigned int RECON_FALSE_POSITIVE_COEF = 16;
static_assert(RECON_FALSE_POSITIVE_COEF <= 256, "Reducing reconciliation false positives beyond 1 in 2**256 is not supported");

/**
 * Maximum number of wtxids stored in a peer local set, bounded to protect the memory use of
 * reconciliation sets and short ids mappings, and CPU used for sketch computation.
 * The inventory rate limiter (see InvToSendBucket in net_processing.cpp) bounds how many
 * transactions we announce between two reconciliation rounds: at the default -txsendrate, about
 * 1540 to an outbound peer and 910 to an inbound one. An honest set should therefore stay below
 * this limit. Transactions that do not fit are announced via fanout instead.
 */
inline constexpr size_t MAX_RECONSET_SIZE = 2000;

/**
 * Largest sketch capacity we work with. EstimateSketchCapacity is capped at it, which only takes
 * effect if the peer sends a q above 1: both set sizes are capped at MAX_RECONSET_SIZE and the
 * estimate adds 1. Decoding cost is quadratic in the capacity, which the sending peer chooses, so
 * received sketches are truncated to this capacity rather than decoded at whatever size they
 * arrive (BIP-330 sets no limit).
 */
inline constexpr uint32_t MAX_SKETCH_CAPACITY = MAX_RECONSET_SIZE + 1;

/**
 * How often we initiate a reconciliation with each peer. Requests to different peers are spread
 * evenly over this interval.
 * Transactions mostly reach us through fanout connections, and reconciliation picks up the rest.
 * Reconciling more often would add a constant bandwidth overhead for little gain, whereas
 * reconciling less often would delay the transactions that only arrive this way.
 */
inline constexpr std::chrono::microseconds RECON_REQUEST_INTERVAL{30s};

/**
 * An inbound peer that has not completed a reconciliation round for this long is considered stale,
 * and is the first to go when another peer needs its slot. Peers are expected to reconcile with us
 * every RECON_REQUEST_INTERVAL.
 */
inline constexpr std::chrono::microseconds INBOUND_RECON_STALE_TIMEOUT{4 * RECON_REQUEST_INTERVAL};

/** Represents phase of the current reconciliation round with a peer. */
enum class ReconciliationPhase
{
    NONE,
    INIT_REQUESTED,
    INIT_RESPONDED,
};

/**
 * Salt (specified by BIP-330) constructed from contributions from both peers. It is used
 * to compute transaction short IDs, which are then used to construct a sketch representing a set
 * of transactions we want to announce to the peer.
 */
inline uint256 ComputeSalt(uint64_t salt1, uint64_t salt2)
{
    // According to BIP-330, salts should be combined in ascending order.
    return (HashWriter(RECON_SALT_HASHER) << std::min(salt1, salt2) << std::max(salt1, salt2)).GetSHA256();
}

/** Keeps track of txreconciliation-related per-peer state. */
class TxReconciliationState
{
public:
    /**
     * Reconciliation protocol assumes using one role consistently: either a reconciliation
     * initiator (requesting sketches), or responder (sending sketches). This defines our role,
     * based on the direction of the p2p connection.
     */
    bool m_we_initiate;

    /** Keep track of the reconciliation phase with the peer. */
    ReconciliationPhase m_phase{ReconciliationPhase::NONE};

    /**
     * Store all wtxids that we would announce to the peer (policy checks passed, etc.)
     * in this set instead of announcing them right away. When reconciliation time comes, we will
     * compute a compressed representation of this set (a "sketch") and use it to efficiently
     * reconcile this set with a set on the peer's side.
     */
    std::unordered_set<Wtxid, SaltedWtxidHasher> m_local_set;

    /**
     * Reconciliation sketches are computed over short transaction IDs.
     * This is a cache of these IDs enabling faster lookups of full wtxids,
     * useful when the peer asks for missing transactions by short IDs
     * at the end of a reconciliation round.
     * We also use this to keep track of short ID collisions. In case of a
     * collision, both transactions should be fanout.
     */
    std::map<uint32_t, Wtxid> m_short_id_mapping;

    /**
     * The following fields are specific to only reconciliations initiated by the peer.
     */

    /**
     * Once we send a sketch, the peer finalizes the round after a delay (at least network
     * latency), and new transactions may come during that time. To avoid mixing old and new
     * transactions, the sketched ones are moved to a reconciliation set snapshot when the sketch
     * is sent, and the peer's finalization is resolved against it.
     * New transactions are kept in the regular reconciliation set.
     */
    std::unordered_set<Wtxid, SaltedWtxidHasher> m_local_set_snapshot;

    /** Same as non-snapshot set above, but for the transactions in the snapshot. */
    std::map<uint32_t, Wtxid> m_short_id_mapping_snapshot;

    /**
     * Capacity of the sketch we sent, which bounds how many transactions the peer can ask for when
     * finalizing the round (0 if we sent an empty sketch).
     */
    uint32_t m_capacity_snapshot{0};

    /**
     * A peer could announce a transaction to us during reconciliation and after we snapshotted
     * the sketched set, or the transaction could leave our mempool meanwhile. We don't remove it
     * from the snapshot, so the snapshot keeps matching the sketch we sent. Instead, we just
     * remember those transactions, and filter them out when we announce data from the snapshot.
     */
    std::set<Wtxid> m_announced_while_reconciling;

    /**
     * The value transmitted from the peer with a reconciliation requests is stored here until
     * we respond to that request with a sketch.
     */
    double m_remote_q{0};

    /**
     * A reconciliation request comes from a peer with a reconciliation set size from their side,
     * which is supposed to help us to estimate set difference size. The value is stored here until
     * we respond to that request with a sketch.
     */
    uint16_t m_remote_set_size{0};

    /**
     * When the peer last completed a reconciliation round, or when it registered if it has
     * completed none. Only tracked for peers that initiate (inbound), to tell stale ones apart.
     */
    std::chrono::microseconds m_last_progress{0};

    TxReconciliationState(bool we_initiate, uint64_t k0, uint64_t k1) : m_we_initiate(we_initiate), m_hasher(k0, k1) {}

    /**
     * Reconciliation sketches are computed over short transaction IDs.
     * Short IDs are salted with a link-specific constant value.
     */
    uint32_t ComputeShortID(const Wtxid& wtxid) const;

    /**
     * Look up the transaction in the peer's reconciliation set with the given short ID, if any.
     * Adding a different transaction with the same short ID would be a collision.
     */
    std::optional<Wtxid> FindByShortID(uint32_t short_id) const;

    /**
     * Estimate the capacity of the sketch we send in response to a reconciliation request, based on
     * the local set size and the parameters the peer sent with the request.
     */
    uint32_t EstimateSketchCapacity(size_t local_set_size) const;

    /**
     * Reconciliation involves computing a space-efficient representation of transaction identifiers (a sketch).
     * A sketch has a capacity meaning it allows reconciling at most a certain number of elements (see BIP-330).
     */
    Minisketch ComputeSketch(uint32_t capacity);

    /**
     * Once we sent a sketch as the responder, move the sketched set (m_local_set and
     * m_short_id_mapping) to the snapshot and clear it, remembering the capacity used. The peer's
     * finalization is resolved against the snapshot, while transactions arriving in the meantime
     * go to the cleared set, to be reconciled next time.
     */
    void SnapshotLocalSet(uint32_t sketch_capacity);

    /** Clears the peer's reconciliation state once a round is over. */
    void Clear();

    /**
     * Get all the transactions we have stored for this peer, either from the local set
     * or the snapshot, depending on the provided flag.
     */
    std::vector<Wtxid> GetAllTransactions(bool from_snapshot) const;

    /**
     * When during reconciliation we find a set difference successfully (by combining sketches),
     * we want to find which transactions are missing on our and on their side.
     * For those missing on our side, we may only find short IDs.
     */
    std::pair<std::vector<uint32_t>, std::vector<Wtxid>> GetRelevantIDsFromShortIDs(const std::vector<uint64_t>& diff) const;

    /**
     * After a reconciliation round passed, transactions missing by our peer are known by short ID.
     * Look up their full wtxid locally to announce them to the peer.
     */
    std::vector<Wtxid> GetWtxidsFromShortIDs(const std::vector<uint32_t>& remote_missing_short_ids) const;

private:
    /** Hasher used to compute salted short IDs, which are necessary for transaction reconciliations. */
    PresaltedSipHasher m_hasher;

    /** Clears the peer's local set. To be called once the reconciliation flow has completed. */
    void ClearLocalSet()
    {
        m_local_set.clear();
        m_short_id_mapping.clear();
    }

    /** Clears the snapshot of a peer's local set. To be called once the reconciliation flow has completed. */
    void ClearLocalSetSnapshot()
    {
        m_local_set_snapshot.clear();
        m_short_id_mapping_snapshot.clear();
        m_announced_while_reconciling.clear();
        m_capacity_snapshot = 0;
    }
};

/** Actual implementation for TxReconciliationTracker's data structure. */
class TxReconciliationTrackerImpl {
public:
    mutable Mutex m_txreconciliation_mutex;

    // Local protocol version
    uint32_t m_recon_version;

    /**
     * Keeps track of txreconciliation states of eligible peers.
     * For pre-registered peers, the locally generated salt is stored.
     * For registered peers, the locally generated salt is forgotten, and the state (including
     * "full" salt) is stored instead.
     */
    std::unordered_map<NodeId, std::variant<uint64_t, TxReconciliationState>> m_states GUARDED_BY(m_txreconciliation_mutex);

    /**
     * Queue of the peers we initiate reconciliations with. Peers are served in order, so that each
     * one is reconciled with at a regular interval. That keeps the set sizes, and with them the
     * estimate of the set difference, comparable from one round to the next: a sketch that is too
     * small fails to decode, and one that is too large wastes bandwidth.
     */
    std::deque<NodeId> m_queue GUARDED_BY(m_txreconciliation_mutex);

    /** Make reconciliation requests periodically to make reconciliations efficient. */
    std::chrono::microseconds m_next_recon_request GUARDED_BY(m_txreconciliation_mutex){0};

    explicit TxReconciliationTrackerImpl(uint32_t recon_version) : m_recon_version(recon_version) {}

    uint64_t PreRegisterPeer(NodeId peer_id, uint64_t local_salt) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    util::Expected<void, ReconciliationError> RegisterPeer(NodeId peer_id, bool is_peer_inbound, uint32_t peer_recon_version,
                                                           uint64_t remote_salt) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    bool EnqueuePeer(NodeId peer_id) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    /** For calls within this class use GetRegisteredPeerState instead. */
    bool IsPeerRegistered(NodeId peer_id) const EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    bool IsPeerNextToReconcileWith(NodeId peer_id, std::chrono::microseconds now) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    void ForgetPeer(NodeId peer_id) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    std::optional<NodeId> GetStalestInboundPeer(const std::set<NodeId>& peers, std::chrono::microseconds now) const EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    util::Expected<void, AddToSetError> AddToSet(NodeId peer_id, const Wtxid& wtxid) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    bool TryRemovingFromSet(NodeId peer_id, const Wtxid& wtxid) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    void RemoveFromSets(const std::vector<Wtxid>& wtxids) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    util::Expected<ReconciliationRequestParams, ReconciliationError> InitiateReconciliationRequest(NodeId peer_id) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    util::Expected<void, ReconciliationError> HandleReconciliationRequest(NodeId peer_id, uint16_t peer_recon_set_size, uint16_t peer_q) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    bool ShouldRespondToReconciliationRequest(NodeId peer_id, std::vector<uint8_t>& skdata) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    util::Expected<HandleSketchResult, ReconciliationError> HandleSketch(NodeId peer_id, const std::vector<uint8_t>& skdata) EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

    util::Expected<std::vector<Wtxid>, ReconciliationError> HandleReconcilDiff(NodeId peer_id, bool recon_result, const std::vector<uint32_t>& remote_missing_short_ids)
        EXCLUSIVE_LOCKS_REQUIRED(!m_txreconciliation_mutex);

private:
    TxReconciliationState* GetRegisteredPeerState(NodeId peer_id) EXCLUSIVE_LOCKS_REQUIRED(m_txreconciliation_mutex);

    /**
     * Schedules a reconciliation request with the next outbound peer in our reconciliation queue.
     * The next time depends on the number of peers on our queue, so we can reconcile with all of them
     * once every RECON_REQUEST_INTERVAL.
     */
    void ScheduleNextReconRequest(std::chrono::microseconds now) EXCLUSIVE_LOCKS_REQUIRED(m_txreconciliation_mutex);

    util::Expected<HandleSketchResult, ReconciliationError> HandleInitialSketch(TxReconciliationState& peer_state, NodeId peer_id, const std::vector<uint8_t>& skdata) const;
};
} // namespace node
#endif // BITCOIN_NODE_TXRECONCILIATION_IMPL_H
