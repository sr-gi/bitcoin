#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers to test reconciliation-based transaction relay, both initiator and responder roles"""

import math
import random

from test_framework.crypto.siphash import siphash256
from test_framework.key import TaggedHash
from test_framework.messages import (
    CInv,
    MSG_BLOCK,
    MSG_WTX,
    msg_getdata,
    msg_inv,
    msg_reconcildiff,
    msg_reqsketchext,
    msg_reqtxrcncl,
    msg_sendtxrcncl,
    msg_sketch,
    msg_verack,
    msg_wtxidrelay,
)
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


# Specified in BIP-330
Q_PRECISION = (2 << 14) - 1
FIELD_BITS = 32
FIELD_MODULUS = (1 << FIELD_BITS) + 0b10001101
BYTES_PER_SKETCH_CAPACITY = FIELD_BITS // 8

# Taken from txreconciliation_impl.h
MAX_RECONSET_SIZE = 2000
MAX_SKETCH_CAPACITY = MAX_RECONSET_SIZE + 1
RECON_FALSE_POSITIVE_COEF = 16
RECON_REQUEST_INTERVAL = 30
# The q coefficient the node uses (0.25), formatted as it is sent in a REQTXRCNCL (rounded up)
Q_FORMATTED = math.ceil(0.25 * Q_PRECISION)

# Average inventory trickle (Poisson) intervals, taken from net_processing.cpp.
INBOUND_INVENTORY_BROADCAST_INTERVAL = 5
OUTBOUND_INVENTORY_BROADCAST_INTERVAL = 2


def compute_capacity(max_elements):
    """
    Capacity a sketch needs to decode max_elements with a false positive rate of at most
    2^-RECON_FALSE_POSITIVE_COEF. Matches minisketch_compute_capacity for 32-bit fields.
    """
    base_fp_bits = math.factorial(max_elements).bit_length() - 1  # floor(log2(max_elements!))
    if base_fp_bits >= RECON_FALSE_POSITIVE_COEF:
        return max_elements
    return max_elements + (RECON_FALSE_POSITIVE_COEF - base_fp_bits + FIELD_BITS - 1) // FIELD_BITS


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
    return [byte for odd_sum in odd_sums for byte in odd_sum.to_bytes(BYTES_PER_SKETCH_CAPACITY, "little")]


def get_short_id(wtxid, salt):
    (k0, k1) = salt
    s = siphash256(k0, k1, wtxid)
    return 1 + (s % 0xFFFFFFFF)


def estimate_sketch_capacity(local_set_size, remote_set_size):
    """
    The capacity of the sketch a responder holding local_set_size transactions sends to an initiator
    that claimed remote_set_size, as in TxReconciliationState::EstimateSketchCapacity.
    """
    remote_set_size = min(remote_set_size, MAX_RECONSET_SIZE)
    set_size_diff = abs(local_set_size - remote_set_size)
    min_size = min(local_set_size, remote_set_size)
    estimated_diff = 1 + math.ceil(Q_FORMATTED / Q_PRECISION * min_size) + set_size_diff
    return compute_capacity(estimated_diff)


class TxReconTestP2PConn(P2PDataStore):
    def __init__(self):
        super().__init__()
        self.mininode_salt = random.randrange(0xffffff)
        self.node_salt = 0
        self.combined_salt = None
        self.last_reqtxrcncl = []
        self.last_sketch = []
        self.last_reconcildiff = []
        self.last_inv = []
        self.last_tx = []

    def on_version(self, message):
        if not self.p2p_connected_to_node:
            self.send_version()
        assert message.nVersion >= 70016, "We expect the node to support WTXID relay"
        self.send_without_ping(msg_wtxidrelay())
        self.send_sendtxrcncl()
        self.send_without_ping(msg_verack())
        self.nServices = message.nServices

    def on_sendtxrcncl(self, message):
        self.node_salt = message.salt
        self.combined_salt = self.compute_salt()

    def on_reqtxrcncl(self, message):
        self.last_reqtxrcncl.append(message)

    def on_sketch(self, message):
        self.last_sketch.append(message)

    def on_reconcildiff(self, message):
        self.last_reconcildiff.append(message)

    def on_inv(self, message):
        # Ignore block announcements, so INVs only ever hold transactions
        wtxids = [inv.hash for inv in message.inv if inv.type != MSG_BLOCK]
        if wtxids:
            self.last_inv.append(wtxids)

    def on_tx(self, message):
        self.last_tx.append(message.tx.wtxid_int)

    def send_sendtxrcncl(self):
        msg = msg_sendtxrcncl()
        msg.salt = self.mininode_salt
        msg.version = 1
        self.send_without_ping(msg)

    def send_reqtxrcncl(self, set_size):
        msg = msg_reqtxrcncl()
        msg.set_size = set_size
        msg.q = Q_FORMATTED
        self.send_without_ping(msg)

    def send_sketch(self, skdata):
        msg = msg_sketch()
        msg.skdata = skdata
        self.send_without_ping(msg)

    def send_reconcildiff(self, success, ask_shortids):
        msg = msg_reconcildiff()
        msg.success = success
        msg.ask_shortids = ask_shortids
        self.send_without_ping(msg)

    def send_reqsketchext(self):
        self.send_without_ping(msg_reqsketchext())

    def send_inv(self, inv_wtxids):
        msg = msg_inv(inv=[CInv(MSG_WTX, h=wtxid) for wtxid in inv_wtxids])
        self.send_without_ping(msg)

    def send_getdata(self, ask_wtxids):
        msg = msg_getdata(inv=[CInv(MSG_WTX, h=wtxid) for wtxid in ask_wtxids])
        self.send_without_ping(msg)

    def compute_salt(self):
        salt1, salt2 = self.node_salt, self.mininode_salt
        salt = min(salt1, salt2).to_bytes(8, "little") + max(salt1, salt2).to_bytes(8, "little")
        h = TaggedHash("Tx Relay Salting", salt)
        k0 = int.from_bytes(h[0:8], "little")
        k1 = int.from_bytes(h[8:16], "little")
        return k0, k1


class ReconciliationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-txreconciliation']]

    def generate_txs(self, wallet, n_mininode_unique, n_node_unique, n_shared):
        mininode_unique = [wallet.create_self_transfer()["tx"] for _ in range(n_mininode_unique)]
        node_unique = [wallet.create_self_transfer()["tx"] for _ in range(n_node_unique)]
        shared = [wallet.create_self_transfer()["tx"] for _ in range(n_shared)]

        tx_submitter = self.nodes[0].add_p2p_connection(P2PDataStore())
        tx_submitter.send_txs_and_test(
            node_unique + shared, self.nodes[0], success=True)
        tx_submitter.peer_disconnect()

        return mininode_unique, node_unique, shared

    def bump_mocktime_past_trickle(self, interval):
        """
        Transactions reach a peer's reconciliation set when its inventory (Poisson) timer fires, which
        cannot be observed. Bump the time by 20 times the timer's average interval instead, so the
        chances of it not having fired are negligible (e^-20).
        """
        self.test_node.bumpmocktime(interval * 20)

    def wait_for_inv(self, peer, expected_wtxids):
        """Wait for the node to announce exactly the expected transactions to the peer, in a single INV."""
        self.wait_until(lambda: len(peer.last_inv) > 0)
        assert_equal(len(peer.last_inv), 1)
        assert_equal(set(expected_wtxids), set(peer.last_inv[0]))
        peer.last_inv.clear()

    def request_transactions_from(self, peer, wtxids_to_request):
        assert_equal(peer.last_tx, [])
        peer.send_getdata(wtxids_to_request)

    def wait_for_txs(self, peer, expected_wtxids):
        """Wait for the node to send exactly the expected transactions to the peer."""
        self.wait_until(lambda: len(peer.last_tx) == len(expected_wtxids))
        assert_equal(set(expected_wtxids), set(peer.last_tx))
        peer.last_tx.clear()

    def run_test(self):
        # Subclasses of BitcoinTestFramework must define run_test
        raise NotImplementedError
