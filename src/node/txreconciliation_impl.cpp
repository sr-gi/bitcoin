// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/txreconciliation_impl.h>
#include <node/txreconciliation.h>

#include <common/system.h>
#include <logging.h>
#include <random.h>
#include <util/check.h>
#include <util/expected.h>
#include <util/log.h>

#include <memory>
#include <unordered_map>
#include <variant>

namespace node {
uint32_t TxReconciliationState::ComputeShortID(const Wtxid& wtxid) const
{
    const uint32_t short_txid = 1 + (m_hasher(wtxid.ToUint256()) % 0xFFFFFFFF);
    return short_txid;
}

uint64_t TxReconciliationTrackerImpl::PreRegisterPeer(NodeId peer_id)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);

    LogDebug(BCLog::TXRECONCILIATION, "Pre-register peer=%d.", peer_id);
    const uint64_t local_salt{FastRandomContext().rand64()};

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
    peer_state->second.emplace<TxReconciliationState>(!is_peer_inbound, full_salt.GetUint64(0), full_salt.GetUint64(1));
    return {};
}

bool TxReconciliationTrackerImpl::IsPeerRegistered(NodeId peer_id) const
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);
    auto peer_state = m_states.find(peer_id);
    return (peer_state != m_states.end() &&
            std::holds_alternative<TxReconciliationState>(peer_state->second));
}

void TxReconciliationTrackerImpl::ForgetPeer(NodeId peer_id)
{
    AssertLockNotHeld(m_txreconciliation_mutex);
    LOCK(m_txreconciliation_mutex);
    if (m_states.erase(peer_id)) {
        LogDebug(BCLog::TXRECONCILIATION, "Forget txreconciliation state of peer=%d.", peer_id);
    }
}

TxReconciliationTracker::TxReconciliationTracker(uint32_t recon_version) : m_impl{std::make_unique<TxReconciliationTrackerImpl>(recon_version)} {}

TxReconciliationTracker::~TxReconciliationTracker() = default;

uint64_t TxReconciliationTracker::PreRegisterPeer(NodeId peer_id)
{
    return m_impl->PreRegisterPeer(peer_id);
}

util::Expected<void, ReconciliationError> TxReconciliationTracker::RegisterPeer(NodeId peer_id, bool is_peer_inbound, uint32_t peer_recon_version, uint64_t remote_salt)
{
    return m_impl->RegisterPeer(peer_id, is_peer_inbound, peer_recon_version, remote_salt);
}

bool TxReconciliationTracker::IsPeerRegistered(NodeId peer_id) const
{
    return m_impl->IsPeerRegistered(peer_id);
}

void TxReconciliationTracker::ForgetPeer(NodeId peer_id)
{
    m_impl->ForgetPeer(peer_id);
}
} // namespace node
