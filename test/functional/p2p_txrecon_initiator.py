#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test reconciliation-based transaction relay (node initiates)"""

import math
import time

from test_framework.messages import msg_reconcildiff, msg_reqtxrcncl, msg_sketch
from test_framework.p2p import P2PDataStore
from test_framework.p2p_txrecon import (
    BYTES_PER_SKETCH_CAPACITY,
    OUTBOUND_INVENTORY_BROADCAST_INTERVAL,
    RECON_REQUEST_INTERVAL,
    TxReconTestP2PConn,
    bump_mocktime_past_trickle,
    create_txs,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class NoVerackTxReconP2PConn(TxReconTestP2PConn):
    """Negotiates reconciliation but never sends VERACK."""
    def send_without_ping(self, message):
        if message.msgtype != b"verack":
            super().send_without_ping(message)


class ReconciliationInitiatorTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-txreconciliation']]

    def add_recon_peer(self, p2p_idx=0):
        return self.node.add_outbound_p2p_connection(TxReconTestP2PConn(), p2p_idx=p2p_idx, connection_type="outbound-recon")

    def start_round(self, n_peer_unique=0, n_node_unique=0, n_shared=0):
        """Connect a peer, create transactions and wait for the node to request a reconciliation."""
        peer = self.add_recon_peer()
        txs = create_txs(self.wallet, self.node, n_peer_unique, n_node_unique, n_shared)
        # This bump also covers RECON_REQUEST_INTERVAL, so the node requests a reconciliation
        bump_mocktime_past_trickle(self.node, OUTBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        assert_equal(peer.wait_for_single("reqtxrcncl").set_size, n_node_unique + n_shared)
        return peer, *txs

    def check_reconcildiff(self, peer, success, ask_shortids):
        """Wait for the peer to receive a RECONCILDIFF, and check its contents."""
        diff = peer.wait_for_single("reconcildiff")
        assert_equal(diff.success, success)
        assert_equal(sorted(diff.ask_shortids), sorted(ask_shortids))

    def test_empty_sketch(self):
        self.log.info('Testing reconciliation flow sending an empty sketch')
        peer, _, node_txs, _ = self.start_round(n_node_unique=10)
        node_wtxids = [tx.wtxid_int for tx in node_txs]
        # The transactions are in the peer's reconciliation set rather than announced
        assert_equal(peer.received["inv"], [])

        # An empty sketch ends the round early: the node reports a failure and announces everything
        peer.send_sketch([], capacity=0)
        self.check_reconcildiff(peer, success=0, ask_shortids=[])
        peer.wait_for_announced_and_served(node_wtxids)

        self.node.disconnect_p2ps()

    def test_decode_failure(self):
        self.log.info('Testing reconciliation flow when the sketch cannot be decoded')
        # Both sides have transactions the other lacks, more than the sketch we'll send can decode
        peer, peer_txs, node_txs, _ = self.start_round(n_peer_unique=5, n_node_unique=5)

        # The node reports the failure and announces everything it had for us
        with self.node.assert_debug_log(['has failed, announcing all']):
            peer.send_sketch([tx.wtxid_int for tx in peer_txs], capacity=1)
            self.check_reconcildiff(peer, success=0, ask_shortids=[])
        peer.wait_for_announced([tx.wtxid_int for tx in node_txs])

        self.node.disconnect_p2ps()

    def test_tx_added_after_request(self):
        self.log.info('Testing a transaction added after the request is part of the round')
        peer, _, node_txs, _ = self.start_round(n_node_unique=1)
        _, late_txs, _ = create_txs(self.wallet, self.node, 0, 1, 0)
        bump_mocktime_past_trickle(self.node, OUTBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        # The node computes its sketch when ours arrives, so it covers both transactions
        peer.send_sketch([], capacity=3)
        self.check_reconcildiff(peer, success=1, ask_shortids=[])
        peer.wait_for_announced([tx.wtxid_int for tx in node_txs + late_txs])

        self.node.disconnect_p2ps()

    def test_interleaved_txs(self):
        self.log.info('Testing reconciliation flow sending interleaved transactions')
        peers = [self.add_recon_peer(i) for i in range(3)]

        # The node has two transactions for each peer
        _, _, shared_txs = create_txs(self.wallet, self.node, 0, 0, 2)
        shared_wtxids = [tx.wtxid_int for tx in shared_txs]
        # This bump also covers RECON_REQUEST_INTERVAL, so the first peer gets its request here
        bump_mocktime_past_trickle(self.node, OUTBOUND_INVENTORY_BROADCAST_INTERVAL)

        # The following requests are scheduled every RECON_REQUEST_INTERVAL / len(peers)
        for i, peer in enumerate(peers):
            if i > 0:
                self.node.bumpmocktime(math.ceil(RECON_REQUEST_INTERVAL / len(peers)) + 1)
            peer.sync_with_ping()
            assert_equal(peer.wait_for_single("reqtxrcncl").set_size, len(shared_txs))

        # Between the request and the sketch, the node receives transactions from the peers, which
        # leave its set for them:
        # - peer0 sends both, leaving the node's set empty, so the round ends early (failure)
        # - peer1 sends the first. The node's set matches the peer's sketch, which holds the second
        # - peer2 sends none. The node finds out the peer lacks the first, and announces it
        peers[0].send_txs_and_test(shared_txs, self.node)
        peers[1].send_txs_and_test(shared_txs[:1], self.node)
        for peer, sketch_wtxids, success in zip(peers, [[], shared_wtxids[1:], shared_wtxids[1:]], [0, 1, 1]):
            peer.send_sketch(sketch_wtxids, capacity=3)
            self.check_reconcildiff(peer, success, ask_shortids=[])

        # Only peer2 gets an announcement (peer0 sent both, so it never would). Pinging peer1 after
        # it makes sure no announcement for it is still in flight when we check.
        peers[2].wait_for_announced(shared_wtxids[:1])
        peers[1].sync_with_ping()
        assert_equal(peers[1].received["inv"], [])

        self.node.disconnect_p2ps()

    def test_protocol_violations(self):
        # Each case checks the specific log, so it cannot pass due to an unrelated disconnection
        self.log.info('Testing protocol violation: reconciliation messages from a peer that did not negotiate it')
        peer = self.node.add_outbound_p2p_connection(P2PDataStore(), p2p_idx=0)
        with self.node.assert_debug_log(['Peer is finalizing reconciliation but never registered']):
            peer.send_without_ping(msg_reconcildiff())
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending REQTXRCNCL as a responder')
        peer = self.add_recon_peer()
        with self.node.assert_debug_log(['Peer is requesting reconciliation but we are the initiator']):
            peer.send_without_ping(msg_reqtxrcncl())
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending SKETCH out of order')
        peer = self.add_recon_peer()
        with self.node.assert_debug_log(['Peer is sending a sketch we did not request']):
            peer.send_without_ping(msg_sketch())
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending RECONCILDIFF as a responder')
        peer = self.add_recon_peer()
        with self.node.assert_debug_log(['Peer is finalizing reconciliation but we are the initiator']):
            peer.send_without_ping(msg_reconcildiff(success=1))
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending a malformed SKETCH')
        peer, _, _, _ = self.start_round()
        with self.node.assert_debug_log(['Peer is sending a malformed sketch']):
            peer.send_without_ping(msg_sketch(bytes(BYTES_PER_SKETCH_CAPACITY - 1)))
            peer.wait_for_disconnect()

    def test_pre_verack_peer_does_not_block_queue(self):
        self.log.info('Testing a peer withholding VERACK does not block reconciliation with other peers')
        # The stalling peer registers first. If that queued it, it would never be scheduled (peers
        # that have not completed the handshake are skipped) and would block every peer behind it.
        with self.node.assert_debug_log(["Register peer="], timeout=10):
            stalling_peer = self.node.add_outbound_p2p_connection(
                NoVerackTxReconP2PConn(), p2p_idx=0, connection_type="outbound-recon", wait_for_verack=False)
        honest_peer = self.add_recon_peer(1)

        self.node.bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        honest_peer.sync_with_ping()
        honest_peer.wait_for_single("reqtxrcncl")
        assert stalling_peer.is_connected

        self.node.disconnect_p2ps()

    def test_flow(self):
        self.log.info('Testing reconciliation flow')
        # Sharing most of the transactions keeps the difference decodable
        peer, peer_unique_txs, node_unique_txs, shared_txs = self.start_round(n_peer_unique=3, n_node_unique=3, n_shared=20)
        node_unique_wtxids = [tx.wtxid_int for tx in node_unique_txs]

        # The node decodes the difference (six transactions) and asks for our unique ones
        short_ids = peer.send_sketch([tx.wtxid_int for tx in peer_unique_txs + shared_txs], capacity=7)
        self.check_reconcildiff(peer, success=1, ask_shortids=short_ids[:len(peer_unique_txs)])

        # The node announces its unique transactions only: it knows we have the shared ones
        peer.wait_for_announced_and_served(node_unique_wtxids)
        # Send the node the transactions it asked for
        peer.send_txs_and_test(peer_unique_txs, self.node)

    def run_test(self):
        self.node = self.nodes[0]
        self.node.setmocktime(int(time.time()))
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 512)

        self.test_empty_sketch()
        self.test_decode_failure()
        self.test_tx_added_after_request()
        self.test_interleaved_txs()
        self.test_protocol_violations()
        self.test_pre_verack_peer_does_not_block_queue()
        self.test_flow()


if __name__ == '__main__':
    ReconciliationInitiatorTest(__file__).main()
