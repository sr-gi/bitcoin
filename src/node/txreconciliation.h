// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_TXRECONCILIATION_H
#define BITCOIN_NODE_TXRECONCILIATION_H

#include <crypto/siphash.h>
#include <hash.h>
#include <minisketch.h>
#include <primitives/transaction_identifier.h>
#include <uint256.h>
#include <util/hasher.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <unordered_set>
#include <utility>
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
    uint16_t m_capacity_snapshot{0};

    /**
     * A peer could announce a transaction to us during reconciliation and after we snapshotted
     * the sketched set. We don't remove it from the snapshot, so the snapshot keeps matching
     * the sketch we sent. Instead, we just remember those transactions, and filter them out when
     * we announce data from the snapshot.
     */
    std::set<Wtxid> m_announced_while_reconciling;

    /**
     * The value transmitted from the peer with a reconciliation requests is stored here until
     * we respond to that request with a sketch.
     */
    double m_remote_q;

    /**
     * A reconciliation request comes from a peer with a reconciliation set size from their side,
     * which is supposed to help us to estimate set difference size. The value is stored here until
     * we respond to that request with a sketch.
     */
    uint16_t m_remote_set_size;

    TxReconciliationState(bool we_initiate, uint64_t k0, uint64_t k1) : m_we_initiate(we_initiate), m_hasher(k0, k1) {}

    /**
     * Reconciliation sketches are computed over short transaction IDs.
     * Short IDs are salted with a link-specific constant value.
     */
    uint32_t ComputeShortID(const Wtxid& wtxid) const;

    /**
     * Check whether a given wtxid has a short ID collision with an existing transaction in the peer's reconciliation state.
     * If a collision is found, sets collision to the wtxid of the conflicting transaction.
    */
    bool HasCollision(const Wtxid& wtxid, Wtxid& collision, uint32_t &short_id);

    /**
     * Estimate a capacity of a sketch we will send or use locally (to find set difference) based on the local set size.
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
    void SnapshotLocalSet(uint16_t sketch_capacity);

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
} // namespace node
#endif // BITCOIN_NODE_TXRECONCILIATION_H
