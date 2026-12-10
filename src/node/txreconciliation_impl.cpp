// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/txreconciliation_impl.h>
#include <node/txreconciliation.h>

#include <common/system.h>
#include <logging.h>
#include <node/minisketchwrapper.h>
#include <random.h>
#include <util/check.h>
#include <util/expected.h>
#include <util/log.h>
#include <util/time.h>

#include <algorithm>
#include <cmath>
#include <deque>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace node {
uint32_t TxReconciliationState::ComputeShortID(const Wtxid& wtxid) const
{
    const uint32_t short_txid = 1 + (m_hasher(wtxid.ToUint256()) % 0xFFFFFFFF);
    return short_txid;
}

std::optional<Wtxid> TxReconciliationState::FindByShortID(uint32_t short_id) const
{
    const auto iter = m_short_id_mapping.find(short_id);
    if (iter == m_short_id_mapping.end()) return std::nullopt;
    return iter->second;
}

uint32_t TxReconciliationState::EstimateSketchCapacity(size_t local_set_size) const
{
    const auto set_size_diff = static_cast<uint16_t>(std::abs(int(local_set_size) - int(m_remote_set_size)));
    const uint16_t min_size = std::min(uint16_t(local_set_size), m_remote_set_size);
    // Round up to match the bias the sender applied to q (check BIP-330) and to err on the side of a larger sketch
    // (an under-estimate makes decoding fail, falling back to announcing everything).
    const auto weighted_min_size = static_cast<uint32_t>(std::ceil(m_remote_q * min_size));
    const uint32_t estimated_diff = 1 + weighted_min_size + set_size_diff;
    // The peer chooses q, so cap the result.
    return std::min<uint32_t>(minisketch_compute_capacity(RECON_FIELD_SIZE, estimated_diff, RECON_FALSE_POSITIVE_COEF), MAX_SKETCH_CAPACITY);
}

Minisketch TxReconciliationState::ComputeSketch(uint32_t capacity)
{
    // Make sure the capacity is within bounds
    Assume(capacity > 0 && capacity <= MAX_SKETCH_CAPACITY);

    Minisketch sketch = node::MakeMinisketch32(capacity);

    for (const auto& wtxid : m_local_set) {
        sketch.Add(ComputeShortID(wtxid));
    }

    return sketch;
}

void TxReconciliationState::SnapshotLocalSet(uint32_t sketch_capacity)
{
    Assume(!m_we_initiate);
    Assume(m_local_set_snapshot.empty());
    m_capacity_snapshot = sketch_capacity;
    m_local_set_snapshot.insert(m_local_set.begin(), m_local_set.end());
    m_short_id_mapping_snapshot = m_short_id_mapping;
    m_local_set.clear();
    m_short_id_mapping.clear();
}

void TxReconciliationState::Clear()
{
    // As the initiator, the round is completed as soon as the sketch is received, so nothing can
    // have been added to the set meanwhile. As the responder, the set holds transactions received
    // after we sent our sketch (which were snapshotted), so it must be kept for the next round.
    if (m_we_initiate) ClearLocalSet();
    ClearLocalSetSnapshot();
    m_phase = ReconciliationPhase::NONE;
}

std::vector<Wtxid> TxReconciliationState::GetAllTransactions(bool from_snapshot) const
{
    return from_snapshot ? std::vector<Wtxid>(m_local_set_snapshot.begin(), m_local_set_snapshot.end()) :
                        std::vector<Wtxid>(m_local_set.begin(), m_local_set.end());
}

std::pair<std::vector<uint32_t>, std::vector<Wtxid>> TxReconciliationState::GetRelevantIDsFromShortIDs(const std::vector<uint64_t>& diff) const
{
    std::vector<Wtxid> remote_missing{};
    std::vector<uint32_t> local_missing{};
    // diff elements are 64-bit since Minisketch::Decode works with 64-bit elements, no matter what the field element size is.
    // In our case, elements are always 32-bit long, so we can safely cast them down.
    for (const auto& diff_short_id : diff) {
        // Make sure we are within the 32-bit range.
        Assume(diff_short_id <= std::numeric_limits<uint32_t>::max());
        const auto local_tx = m_short_id_mapping.find(diff_short_id);
        if (local_tx != m_short_id_mapping.end()) {
            remote_missing.push_back(local_tx->second);
        } else {
            local_missing.push_back(diff_short_id);
        }
    }

    return {std::move(local_missing), std::move(remote_missing)};
}

std::vector<Wtxid> TxReconciliationState::GetWtxidsFromShortIDs(const std::vector<uint32_t>& remote_missing_short_ids) const
{
    std::vector<Wtxid> remote_missing;
    // A short id repeated by the peer refers to the same transaction, so only look each one up once.
    std::set<uint32_t> unique_short_ids{remote_missing_short_ids.begin(), remote_missing_short_ids.end()};
    for (const auto& missing_short_id : unique_short_ids) {
        const auto local_tx = m_short_id_mapping_snapshot.find(missing_short_id);
        if (local_tx != m_short_id_mapping_snapshot.end()) {
            remote_missing.push_back(local_tx->second);
        }
    }
    return remote_missing;
}

TxReconciliationState* TxReconciliationTrackerImpl::GetRegisteredPeerState(NodeId peer_id)
{
    AssertLockHeld(m_txreconciliation_mutex);
    auto salt_or_state = m_states.find(peer_id);
    if (salt_or_state == m_states.end()) return nullptr;

    return std::get_if<TxReconciliationState>(&salt_or_state->second);
}

void TxReconciliationTrackerImpl::ScheduleNextReconRequest(std::chrono::microseconds now)
{
    // We have one timer for the entire queue. This is safe because we initiate reconciliations
    // with outbound connections, which are unlikely to game this timer in a serious way.
    // FIXME: This is not great. If two nodes get added back to back, the second peer would have to
    // wait for 3*RECON_REQUEST_INTERVAL/2 instead of RECON_REQUEST_INTERVAL/2 seconds to reconcile.
    Assume(!m_queue.empty());
    m_next_recon_request = now + (RECON_REQUEST_INTERVAL / m_queue.size());
}

util::Expected<HandleSketchResult, ReconciliationError> TxReconciliationTrackerImpl::HandleInitialSketch(TxReconciliationState& peer_state, NodeId peer_id, const std::vector<uint8_t>& skdata) const
{
    Assume(peer_state.m_we_initiate);
    Assume(peer_state.m_phase == ReconciliationPhase::INIT_REQUESTED);

    // The serialized remote sketch size needs to be a multiple of the sketch element size, otherwise we received a malformed sketch.
    if (skdata.size() % BYTES_PER_SKETCH_CAPACITY != 0) return util::Unexpected{ReconciliationError::PROTOCOL_VIOLATION};

    // Bigger sketches are not a protocol violation (BIP-330 sets no limit), but we only decode up
    // to MAX_SKETCH_CAPACITY: the first n elements of a sketch are a valid sketch of capacity n
    // over the same set.
    const auto remote_sketch_capacity = std::min(uint32_t(skdata.size() / BYTES_PER_SKETCH_CAPACITY), MAX_SKETCH_CAPACITY);

    std::optional<Minisketch> local_sketch, remote_sketch;
    if (remote_sketch_capacity != 0) {
        remote_sketch = node::MakeMinisketch32(remote_sketch_capacity).Deserialize(std::span{skdata}.first(remote_sketch_capacity * BYTES_PER_SKETCH_CAPACITY));

        if (!peer_state.m_local_set.empty()) {
            local_sketch = peer_state.ComputeSketch(remote_sketch_capacity);
        }
    }

    std::vector<uint32_t> txs_to_request;
    std::vector<Wtxid> txs_to_announce;
    bool result{false};

    // Reconciliation is pointless if either side has nothing:
    // 1. the remote sketch is empty: the peer has no transactions for us, or we told it we had none
    //    for it when initiating reconciliation;
    // 2. our local set is empty, so there is no local sketch to merge.
    if (!remote_sketch.has_value() || !local_sketch.has_value()) {
        // Announce all transactions we have.
        txs_to_announce = peer_state.GetAllTransactions(/*from_snapshot=*/false);
        LogDebug(BCLog::TXRECONCILIATION, "Reconciliation we initiated with peer=%d terminated due to empty sketch. " /* Continued */
                                          "Announcing all %i transactions from the local set.", peer_id, txs_to_announce.size());
    } else {
        // Attempt to decode the set difference
        size_t max_elements = minisketch_compute_max_elements(RECON_FIELD_SIZE, remote_sketch_capacity, RECON_FALSE_POSITIVE_COEF);
        std::vector<uint64_t> differences(max_elements);
        if (local_sketch.value().Merge(remote_sketch.value()).Decode(differences)) {
            // Identify locally/remotely missing transactions.
            std::tie(txs_to_request, txs_to_announce) = peer_state.GetRelevantIDsFromShortIDs(differences);
            result = true;
            LogDebug(BCLog::TXRECONCILIATION, "Reconciliation we initiated with peer=%d has succeeded, request %i txs, announce %i txs.",
                peer_id, txs_to_request.size(), txs_to_announce.size());
        } else {
            // The difference was larger than the sketch could decode. Announce all transactions
            // we have; once we report the failure, the peer announces all of theirs too.
            txs_to_announce = peer_state.GetAllTransactions(/*from_snapshot=*/false);
            LogDebug(BCLog::TXRECONCILIATION, "Reconciliation we initiated with peer=%d has failed, announcing all %i transactions from the local set.",
                peer_id, txs_to_announce.size());
        }
    }

    // Update local reconciliation state for the peer.
    peer_state.Clear();

    return HandleSketchResult{std::move(txs_to_request), std::move(txs_to_announce), result};
}

uint64_t TxReconciliationTrackerImpl::PreRegisterPeer(NodeId peer_id, uint64_t local_salt)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    LogDebug(BCLog::TXRECONCILIATION, "Pre-register peer=%d.", peer_id);

    // We do this exactly once per peer (which are unique by NodeId, see GetNewNodeId) so it's
    // safe to assume we don't have this record yet.
    Assume(m_states.emplace(peer_id, local_salt).second);
    return local_salt;
}

util::Expected<void, ReconciliationError> TxReconciliationTrackerImpl::RegisterPeer(NodeId peer_id, bool is_peer_inbound, uint32_t peer_recon_version, uint64_t remote_salt)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = m_states.find(peer_id);
    if (peer_state == m_states.end()) return util::Unexpected{ReconciliationError::NOT_FOUND};
    if (std::holds_alternative<TxReconciliationState>(peer_state->second)) {
        return util::Unexpected{ReconciliationError::ALREADY_REGISTERED};
    }
    uint64_t local_salt = std::get<uint64_t>(peer_state->second);

    // If the peer supports the version which is lower than ours, we downgrade to the version
    // it supports. For now, this only guarantees that nodes with future reconciliation
    // versions have the choice of reconciling with this current version. However, they also
    // have the choice to refuse supporting reconciliations if the common version is not
    // satisfactory (e.g. too low).
    const uint32_t recon_version{std::min(peer_recon_version, m_recon_version)};
    // v1 is the lowest version, so suggesting something below must be a protocol violation.
    if (recon_version < 1) return util::Unexpected{ReconciliationError::PROTOCOL_VIOLATION};

    LogDebug(BCLog::TXRECONCILIATION, "Register peer=%d (inbound=%i).", peer_id, is_peer_inbound);

    const uint256 full_salt{ComputeSalt(local_salt, remote_salt)};
    auto& state{peer_state->second.emplace<TxReconciliationState>(!is_peer_inbound, full_salt.GetUint64(0), full_salt.GetUint64(1))};
    state.m_last_progress = GetTime<std::chrono::microseconds>();
    return {};
}

bool TxReconciliationTrackerImpl::EnqueuePeer(NodeId peer_id)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    const auto peer_state = GetRegisteredPeerState(peer_id);
    // We only initiate reconciliations with outbound peers, so only they are queued.
    if (!peer_state || !peer_state->m_we_initiate) return false;
    if (std::find(m_queue.begin(), m_queue.end(), peer_id) != m_queue.end()) return false;

    m_queue.push_back(peer_id);
    // If this is the first outbound peer queued for reconciliation, don't bother instantly requesting reconciliation.
    // Set the next request one RECON_REQUEST_INTERVAL in the future so we have time to gather some transactions
    if (m_queue.size() == 1) {
        ScheduleNextReconRequest(GetTime<std::chrono::microseconds>());
    }
    return true;
}

bool TxReconciliationTrackerImpl::IsPeerRegistered(NodeId peer_id) const
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);
    auto peer_state = m_states.find(peer_id);
    return (peer_state != m_states.end() &&
            std::holds_alternative<TxReconciliationState>(peer_state->second));
}

bool TxReconciliationTrackerImpl::IsPeerNextToReconcileWith(NodeId peer_id, std::chrono::microseconds now)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return false;
    if (m_queue.empty()) return false;

    if (m_next_recon_request <= now && m_queue.front() == peer_id) {
        Assume(peer_state->m_we_initiate);
        m_queue.pop_front();
        m_queue.push_back(peer_id);

        // If the phase is not NONE, the peer hasn't concluded the previous reconciliation cycle.
        // We won't be updating the shared reconciliation timer, to let the next peer on the queue take
        // its place without waiting. Moreover, we won't send another reconciliation request to this peer
        // until the previous one is completed (InitiateReconciliationRequest will shortcut)
        if (peer_state->m_phase == ReconciliationPhase::NONE) ScheduleNextReconRequest(now);
        return true;
    }

    return false;
}

void TxReconciliationTrackerImpl::ForgetPeer(NodeId peer_id)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    // A registered outbound peer may not be queued yet (e.g. it is forgotten before completing
    // the handshake), so this is a no-op in that case.
    std::erase(m_queue, peer_id);

    if (m_states.erase(peer_id)) {
        LogDebug(BCLog::TXRECONCILIATION, "Forget txreconciliation state of peer=%d.", peer_id);
    }
}

std::optional<NodeId> TxReconciliationTrackerImpl::GetStalestInboundPeer(const std::set<NodeId>& peers, std::chrono::microseconds now) const
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    std::optional<NodeId> stalest;
    auto oldest_progress{now - INBOUND_RECON_STALE_TIMEOUT};
    for (const NodeId peer_id : peers) {
        const auto it{m_states.find(peer_id)};
        if (it == m_states.end()) continue;
        const auto* peer_state{std::get_if<TxReconciliationState>(&it->second)};
        if (!peer_state || peer_state->m_we_initiate) continue;
        if (peer_state->m_last_progress < oldest_progress) {
            oldest_progress = peer_state->m_last_progress;
            stalest = peer_id;
        }
    }
    return stalest;
}

util::Expected<void, AddToSetError> TxReconciliationTrackerImpl::AddToSet(NodeId peer_id, const Wtxid& wtxid)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return util::Unexpected{AddToSetError(ReconciliationError::NOT_FOUND)};

    // Bypass if the wtxid is already in the set
    if (peer_state->m_local_set.contains(wtxid)) {
        LogDebug(BCLog::TXRECONCILIATION, "%s already in reconciliation set for peer=%d. Bypassing.", wtxid.ToString(), peer_id);
        return {};
    }

    // Make sure there is no short id collision between the wtxid we are trying to add
    // and any existing one in the reconciliation set
    const uint32_t short_id{peer_state->ComputeShortID(wtxid)};
    if (const auto collision{peer_state->FindByShortID(short_id)}) {
        return util::Unexpected{AddToSetError(ReconciliationError::SHORTID_COLLISION, *collision)};
    }

    // Transactions which don't make it to the set due to the limit are announced via fanout.
    if (peer_state->m_local_set.size() >= MAX_RECONSET_SIZE) {
        LogDebug(BCLog::TXRECONCILIATION, "Reconciliation set maximum size reached for peer=%d.", peer_id);
        return util::Unexpected{AddToSetError(ReconciliationError::FULL_RECON_SET)};
    }

    if (peer_state->m_local_set.insert(wtxid).second) {
        peer_state->m_short_id_mapping.emplace(short_id, wtxid);
        LogDebug(BCLog::TXRECONCILIATION, "Added %s to the reconciliation set for peer=%d. Now the set contains %i transactions.",
            wtxid.ToString(), peer_id, peer_state->m_local_set.size());
    }
    return {};
}

bool TxReconciliationTrackerImpl::TryRemovingFromSet(NodeId peer_id, const Wtxid& wtxid)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return false;

    const bool removed = peer_state->m_local_set.erase(wtxid) > 0;
    if (removed) {
        peer_state->m_short_id_mapping.erase(peer_state->ComputeShortID(wtxid));
        LogDebug(BCLog::TXRECONCILIATION, "Removed %s from the reconciliation set for peer=%d. Now the set contains %i transactions.",
            wtxid.ToString(), peer_id, peer_state->m_local_set.size());
    }

    if (peer_state->m_local_set_snapshot.contains(wtxid)) {
        peer_state->m_announced_while_reconciling.insert(wtxid);
    }

    return removed;
}

void TxReconciliationTrackerImpl::RemoveFromSets(const std::vector<Wtxid>& wtxids)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    size_t removed{0};
    for (auto& [_, salt_or_state] : m_states) {
        auto* peer_state = std::get_if<TxReconciliationState>(&salt_or_state);
        if (!peer_state) continue;

        for (const auto& wtxid : wtxids) {
            if (peer_state->m_local_set.erase(wtxid) > 0) {
                peer_state->m_short_id_mapping.erase(peer_state->ComputeShortID(wtxid));
                ++removed;
            }
            // The snapshot is left in place so that it keeps matching the sketch we already
            // sent. Flagging it keeps it out of the announcement.
            if (peer_state->m_local_set_snapshot.contains(wtxid)) {
                peer_state->m_announced_while_reconciling.insert(wtxid);
            }
        }
    }

    if (removed > 0) {
        LogDebug(BCLog::TXRECONCILIATION, "Removed %i entries from reconciliation sets for %i transactions no longer available.",
            removed, wtxids.size());
    }
}

util::Expected<ReconciliationRequestParams, ReconciliationError> TxReconciliationTrackerImpl::InitiateReconciliationRequest(NodeId peer_id)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return util::Unexpected{ReconciliationError::NOT_FOUND};

    if (!peer_state->m_we_initiate) return util::Unexpected{ReconciliationError::WRONG_ROLE};

    // Shortcut if the peer hasn't completed the previous reconciliation cycle
    if (peer_state->m_phase != ReconciliationPhase::NONE) return util::Unexpected{ReconciliationError::WRONG_PHASE};
    peer_state->m_phase = ReconciliationPhase::INIT_REQUESTED;

    size_t local_set_size = peer_state->m_local_set.size();

    LogDebug(BCLog::TXRECONCILIATION, "Initiate reconciliation with peer=%d with the following params: local_set_size=%i.",
        peer_id, local_set_size);

    // In future, Q could be recomputed after every reconciliation based on the
    // set differences. For now, it provides good enough results without recompute
    // complexity, but we communicate it here to allow backward compatibility if
    // the value is changed or made dynamic.
    // q is rounded up as per BIP-330.
    return ReconciliationRequestParams{
        .m_set_size = uint16_t(local_set_size),
        .m_q = static_cast<uint16_t>(std::ceil(Q * Q_PRECISION)),
    };
}

util::Expected<void, ReconciliationError> TxReconciliationTrackerImpl::HandleReconciliationRequest(NodeId peer_id, uint16_t peer_recon_set_size, uint16_t peer_q)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return util::Unexpected{ReconciliationError::NOT_FOUND};

    // We only respond to reconciliation requests if the peer is the initiator and we are not
    // in the middle of another reconciliation cycle with it
    if (peer_state->m_we_initiate) return util::Unexpected{ReconciliationError::WRONG_ROLE};
    if (peer_state->m_phase != ReconciliationPhase::NONE) return util::Unexpected{ReconciliationError::WRONG_PHASE};

    // BIP-330 sets no upper bound on q, so any value is accepted.
    const double peer_q_converted = static_cast<double>(peer_q) / Q_PRECISION;
    peer_state->m_remote_q = peer_q_converted;
    // The set size only feeds our sketch capacity estimate. Cap it at the largest set we would
    // ever keep ourselves, so a peer cannot claim an inflated size to make us answer a tiny
    // request with a maximum-capacity sketch. Clamping rather than rejecting keeps us
    // interoperable with implementations whose own set limit is higher than ours.
    peer_state->m_remote_set_size = std::min(peer_recon_set_size, static_cast<uint16_t>(MAX_RECONSET_SIZE));
    peer_state->m_phase = ReconciliationPhase::INIT_REQUESTED;

    LogDebug(BCLog::TXRECONCILIATION, "Reconciliation initiated by peer=%d with the following params: remote_q=%d, remote_set_size=%i.",
        peer_id, peer_q_converted, peer_state->m_remote_set_size);

    return {};
}

bool TxReconciliationTrackerImpl::ShouldRespondToReconciliationRequest(NodeId peer_id, std::vector<uint8_t>& skdata)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);
    skdata.clear();

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return false;
    if (peer_state->m_we_initiate) return false;

    // Return if there is nothing to respond to
    if (peer_state->m_phase != ReconciliationPhase::INIT_REQUESTED) {
        return false;
    }

    // Compute a sketch over the local reconciliation set.
    uint32_t sketch_capacity = 0;

    // We send an empty vector at initial request in the following 2 cases because
    // reconciliation can't help:
    // - if we have nothing on our side
    // - if they have nothing on their side
    // Then, they will terminate reconciliation early and force flooding-style announcement.
    if (peer_state->m_remote_set_size > 0 && peer_state->m_local_set.size() > 0) {
        sketch_capacity = peer_state->EstimateSketchCapacity(peer_state->m_local_set.size());
        // EstimateSketchCapacity estimated difference starts at 1.
        Assume(sketch_capacity > 0);
        skdata = peer_state->ComputeSketch(sketch_capacity).Serialize();
    }

    peer_state->m_phase = ReconciliationPhase::INIT_RESPONDED;
    peer_state->SnapshotLocalSet(sketch_capacity);

    LogDebug(BCLog::TXRECONCILIATION, "Responding with a sketch to reconciliation initiated by peer=%d: sending sketch of capacity=%i.",
        peer_id, sketch_capacity);

    return true;
}

util::Expected<HandleSketchResult, ReconciliationError> TxReconciliationTrackerImpl::HandleSketch(NodeId peer_id, const std::vector<uint8_t>& skdata)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return util::Unexpected{ReconciliationError::NOT_FOUND};
    // We only may receive a sketch from reconciliation responder, not initiator.
    if (!peer_state->m_we_initiate) return util::Unexpected{ReconciliationError::WRONG_ROLE};

    ReconciliationPhase cur_phase = peer_state->m_phase;
    if (cur_phase == ReconciliationPhase::INIT_REQUESTED) {
        return HandleInitialSketch(*peer_state, peer_id, skdata);
    } else {
        LogDebug(BCLog::TXRECONCILIATION, "Received sketch from peer=%d in wrong reconciliation phase=%i.", peer_id, static_cast<int>(cur_phase));
        return util::Unexpected{ReconciliationError::WRONG_PHASE};
    }
}

util::Expected<std::vector<Wtxid>, ReconciliationError> TxReconciliationTrackerImpl::HandleReconcilDiff(NodeId peer_id, bool recon_result, const std::vector<uint32_t>& remote_missing_short_ids)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    auto peer_state = GetRegisteredPeerState(peer_id);
    if (!peer_state) return util::Unexpected{ReconciliationError::NOT_FOUND};
    if (peer_state->m_we_initiate) return util::Unexpected{ReconciliationError::WRONG_ROLE};

    // Check that reconciliation is in the right phase.
    if (peer_state->m_phase != ReconciliationPhase::INIT_RESPONDED) return util::Unexpected{ReconciliationError::WRONG_PHASE};

    if (recon_result && peer_state->m_capacity_snapshot == 0) {
        // In this case, the peer is supposed to terminate the reconciliation with a failure.
        LogDebug(BCLog::TXRECONCILIATION, "Peer=%d violated the protocol by claiming a successful reconciliation after we sent an empty sketch.", peer_id);
        return util::Unexpected{ReconciliationError::PROTOCOL_VIOLATION};
    }

    // A peer can only ask for short ids it learned by decoding the sketch we sent it, and a
    // successful decode yields at most as many elements as that sketch had capacity for. We
    // can bound the number of short ids requested by the peer based on the capacity we used
    // for the sketch we sent it.
    if (remote_missing_short_ids.size() > peer_state->m_capacity_snapshot) {
        LogDebug(BCLog::TXRECONCILIATION, "Peer=%d violated the protocol by requesting %i short ids, more than the %i our sketch could have yielded.",
            peer_id, remote_missing_short_ids.size(), peer_state->m_capacity_snapshot);
        return util::Unexpected{ReconciliationError::PROTOCOL_VIOLATION};
    }

    // The transactions we sketched for the peer are stored in the snapshot, so we operate over
    // it here.
    std::vector<Wtxid> remote_missing;
    // Identify missing transactions based on the reconciliation result sent by the peer.
    if (recon_result) {
        remote_missing = peer_state->GetWtxidsFromShortIDs(remote_missing_short_ids);
    } else {
        // Reconciliation fails if the peer couldn't decode our sketch, or if either side had no
        // transactions. Either way, announce everything we sketched.
        remote_missing = peer_state->GetAllTransactions(/*from_snapshot=*/true);
    }

    // Filter out transactions received from the peer while reconciling.
    std::erase_if(remote_missing, [peer_state](const auto& x) {
        return peer_state->m_announced_while_reconciling.contains(x);
    });

    // Update local reconciliation state for the peer.
    peer_state->Clear();
    peer_state->m_last_progress = GetTime<std::chrono::microseconds>();

    LogDebug(BCLog::TXRECONCILIATION, "Finalizing reconciliation init by peer=%d with result=%i, announcing %i txs (requested by shortID).",
        peer_id, recon_result, remote_missing.size());

    return remote_missing;
}

TxReconciliationTracker::TxReconciliationTracker(uint32_t recon_version) : m_impl{std::make_unique<TxReconciliationTrackerImpl>(recon_version)} {}

TxReconciliationTracker::~TxReconciliationTracker() = default;

uint64_t TxReconciliationTracker::PreRegisterPeer(NodeId peer_id)
{
    const uint64_t local_salt{FastRandomContext().rand64()};
    return m_impl->PreRegisterPeer(peer_id, local_salt);
}

util::Expected<void, ReconciliationError> TxReconciliationTracker::RegisterPeer(NodeId peer_id, bool is_peer_inbound, uint32_t peer_recon_version, uint64_t remote_salt)
{
    return m_impl->RegisterPeer(peer_id, is_peer_inbound, peer_recon_version, remote_salt);
}

bool TxReconciliationTracker::IsPeerRegistered(NodeId peer_id) const
{
    return m_impl->IsPeerRegistered(peer_id);
}

bool TxReconciliationTracker::EnqueuePeer(NodeId peer_id)
{
    return m_impl->EnqueuePeer(peer_id);
}

bool TxReconciliationTracker::IsPeerNextToReconcileWith(NodeId peer_id, std::chrono::microseconds now)
{
    return m_impl->IsPeerNextToReconcileWith(peer_id, now);
}

void TxReconciliationTracker::ForgetPeer(NodeId peer_id)
{
    m_impl->ForgetPeer(peer_id);
}

std::optional<NodeId> TxReconciliationTracker::GetStalestInboundPeer(const std::set<NodeId>& peers, std::chrono::microseconds now) const
{
    return m_impl->GetStalestInboundPeer(peers, now);
}

util::Expected<void, AddToSetError> TxReconciliationTracker::AddToSet(NodeId peer_id, const Wtxid& wtxid)
{
    return m_impl->AddToSet(peer_id, wtxid);
}

void TxReconciliationTracker::RemoveFromSets(const std::vector<Wtxid>& wtxids)
{
    m_impl->RemoveFromSets(wtxids);
}

bool TxReconciliationTracker::TryRemovingFromSet(NodeId peer_id, const Wtxid& wtxid)
{
    return m_impl->TryRemovingFromSet(peer_id, wtxid);
}

util::Expected<ReconciliationRequestParams, ReconciliationError> TxReconciliationTracker::InitiateReconciliationRequest(NodeId peer_id)
{
    return m_impl->InitiateReconciliationRequest(peer_id);
}

util::Expected<void, ReconciliationError> TxReconciliationTracker::HandleReconciliationRequest(NodeId peer_id, uint16_t peer_recon_set_size, uint16_t peer_q)
{
    return m_impl->HandleReconciliationRequest(peer_id, peer_recon_set_size, peer_q);
}

bool TxReconciliationTracker::ShouldRespondToReconciliationRequest(NodeId peer_id, std::vector<uint8_t>& skdata)
{
    return m_impl->ShouldRespondToReconciliationRequest(peer_id, skdata);
}

util::Expected<HandleSketchResult, ReconciliationError> TxReconciliationTracker::HandleSketch(NodeId peer_id, const std::vector<uint8_t>& skdata)
{
    return m_impl->HandleSketch(peer_id, skdata);
}

util::Expected<std::vector<Wtxid>, ReconciliationError> TxReconciliationTracker::HandleReconcilDiff(NodeId peer_id, bool recon_result, const std::vector<uint32_t>& remote_missing_short_ids)
{
    return m_impl->HandleReconcilDiff(peer_id, recon_result, remote_missing_short_ids);
}
} // namespace node
