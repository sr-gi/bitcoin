#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers to test reconciliation-based transaction relay, both initiator and responder roles"""

import math

from test_framework.crypto.siphash import siphash256
from test_framework.key import TaggedHash
from test_framework.messages import (
    CInv,
    MSG_BLOCK,
    MSG_WTX,
    SEQUENCE_FINAL,
    hash256,
    msg_getdata,
    msg_inv,
    msg_reconcildiff,
    msg_reqtxrcncl,
    msg_sketch,
)
from test_framework.p2p import (
    P2P_TXRECONCILIATION_SALT,
    P2PDataStore,
    p2p_lock,
)
from test_framework.util import assert_equal


# Specified in BIP-330
Q_PRECISION = (2 << 14) - 1
FIELD_BITS = 32
FIELD_MODULUS = (1 << FIELD_BITS) + 0b10001101
BYTES_PER_SKETCH_CAPACITY = FIELD_BITS // 8

# Taken from txreconciliation_impl.h
RECON_REQUEST_INTERVAL = 30
# The q coefficient the node uses (0.25), formatted as it is sent in a REQTXRCNCL (rounded up)
Q_FORMATTED = math.ceil(0.25 * Q_PRECISION)

# Average inventory trickle (Poisson) intervals, taken from net_processing.cpp.
INBOUND_INVENTORY_BROADCAST_INTERVAL = 5
OUTBOUND_INVENTORY_BROADCAST_INTERVAL = 2


def mul2(x):
    """Compute 2*x in GF(2^FIELD_BITS)"""
    return (x << 1) ^ (FIELD_MODULUS if x.bit_length() >= FIELD_BITS else 0)


def mul(x, y):
    """Compute x*y in GF(2^FIELD_BITS)"""
    ret = 0
    for bit in [(x >> i) & 1 for i in range(x.bit_length())]:
        ret, y = ret ^ bit * y, mul2(y)
    return ret


def create_sketch(shortids, capacity):
    """Compute the bytes of a sketch for given shortids and given capacity."""
    odd_sums = [0 for _ in range(capacity)]
    for shortid in shortids:
        squared = mul(shortid, shortid)
        for i in range(capacity):
            odd_sums[i] ^= shortid
            shortid = mul(shortid, squared)
    return b"".join(odd_sum.to_bytes(BYTES_PER_SKETCH_CAPACITY, "little") for odd_sum in odd_sums)


def create_txs(wallet, node, n_peer_unique, n_node_unique, n_shared):
    """Create transactions only the peer has, only the node has, and both have. Returns them in that order."""
    peer_unique, node_unique, shared = [
        [wallet.create_self_transfer()["tx"] for _ in range(n)] for n in (n_peer_unique, n_node_unique, n_shared)]
    for tx in node_unique + shared:
        node.sendrawtransaction(tx.serialize().hex())
    return peer_unique, node_unique, shared


def create_colliding_txs(wallet, peer):
    """
    Create two transactions whose short ids collide on the peer's connection. With every input
    final the locktime is not enforced, so changing it yields as many valid variants as needed.
    """
    txs = [wallet.create_self_transfer(sequence=SEQUENCE_FINAL)["tx"] for _ in range(2)]
    serialized = [tx.serialize_with_witness()[:-4] for tx in txs]
    seen = [{}, {}]  # short id -> locktime, for each transaction
    locktime = 0
    while True:
        locktime += 1
        for i in range(2):
            wtxid = int.from_bytes(hash256(serialized[i] + locktime.to_bytes(4, "little")), "little")
            short_id = peer.short_ids([wtxid])[0]
            seen[i][short_id] = locktime
            if short_id in seen[1 - i]:
                for j in range(2):
                    txs[j].nLockTime = seen[j][short_id]
                return txs


def bump_mocktime_past_trickle(node, interval):
    """
    Transactions reach a peer's reconciliation set when its inventory (Poisson) timer fires, which
    cannot be observed. Bump the time by 20 times the timer's average interval instead, so the
    chances of it not having fired are negligible (e^-20).
    """
    node.bumpmocktime(interval * 20)


class TxReconTestP2PConn(P2PDataStore):
    """A peer that negotiates reconciliation, and keeps the reconciliation and transaction messages it receives."""
    def __init__(self):
        super().__init__()
        self.support_txrcncl = True
        # Salt of the short ids on this connection, set once the node sends its SENDTXRCNCL
        self.salt = None
        self.received = {msgtype: [] for msgtype in ("reqtxrcncl", "sketch", "reconcildiff", "inv", "tx")}

    def on_sendtxrcncl(self, message):
        salt1, salt2 = sorted([message.salt, P2P_TXRECONCILIATION_SALT])
        h = TaggedHash("Tx Relay Salting", salt1.to_bytes(8, "little") + salt2.to_bytes(8, "little"))
        self.salt = int.from_bytes(h[0:8], "little"), int.from_bytes(h[8:16], "little")

    def on_reqtxrcncl(self, message):
        self.received["reqtxrcncl"].append(message)

    def on_sketch(self, message):
        self.received["sketch"].append(message)

    def on_reconcildiff(self, message):
        self.received["reconcildiff"].append(message)

    def on_inv(self, message):
        # Ignore block announcements, so INVs only ever hold transactions
        wtxids = [inv.hash for inv in message.inv if inv.type != MSG_BLOCK]
        if wtxids:
            self.received["inv"].append(wtxids)

    def on_tx(self, message):
        self.received["tx"].append(message.tx.wtxid_int)

    def wait_for_single(self, msgtype):
        """Wait for a message of the given type, check it is the only one received, and return it."""
        self.wait_until(lambda: self.received[msgtype])
        with p2p_lock:
            assert_equal(len(self.received[msgtype]), 1)
            return self.received[msgtype].pop()

    def wait_for_announced(self, wtxids):
        """Wait for the node to announce exactly the given transactions, in a single INV."""
        assert_equal(sorted(self.wait_for_single("inv")), sorted(wtxids))

    def wait_for_announced_and_served(self, wtxids):
        """Same, and check the node sends them when requested."""
        self.wait_for_announced(wtxids)
        self.send_without_ping(msg_getdata(inv=[CInv(MSG_WTX, h=wtxid) for wtxid in wtxids]))
        self.wait_until(lambda: len(self.received["tx"]) == len(wtxids))
        with p2p_lock:
            assert_equal(sorted(self.received["tx"]), sorted(wtxids))
            self.received["tx"].clear()

    def short_ids(self, wtxids):
        k0, k1 = self.salt
        return [1 + (siphash256(k0, k1, wtxid) % 0xFFFFFFFF) for wtxid in wtxids]

    def announce_txs(self, wtxids):
        self.send_and_ping(msg_inv(inv=[CInv(MSG_WTX, h=wtxid) for wtxid in wtxids]))

    def send_reqtxrcncl(self, set_size):
        self.send_without_ping(msg_reqtxrcncl(set_size, Q_FORMATTED))

    def send_sketch(self, wtxids, capacity):
        """Send a sketch of the given transactions and capacity. Returns their short ids."""
        short_ids = self.short_ids(wtxids)
        self.send_without_ping(msg_sketch(create_sketch(short_ids, capacity)))
        return short_ids

    def send_reconcildiff(self, success, wtxids):
        """Finalize a round, asking for the given transactions by short id."""
        self.send_without_ping(msg_reconcildiff(success, self.short_ids(wtxids)))
