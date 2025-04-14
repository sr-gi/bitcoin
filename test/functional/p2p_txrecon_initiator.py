#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test reconciliation-based transaction relay (node initiates)"""

import math
import time

from test_framework.messages import msg_reconcildiff, msg_wtxidrelay
from test_framework.p2p import P2PDataStore
from test_framework.p2p_txrecon import (
    BYTES_PER_SKETCH_CAPACITY,
    MAX_SKETCH_CAPACITY,
    OUTBOUND_INVENTORY_BROADCAST_INTERVAL,
    RECON_REQUEST_INTERVAL,
    ReconciliationTest,
    TxReconTestP2PConn,
    create_sketch,
    estimate_sketch_capacity,
    get_short_id,
)
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class NoVerackTxReconP2PConn(TxReconTestP2PConn):
    """Negotiates reconciliation (WTXIDRELAY + SENDTXRCNCL) but never sends VERACK."""
    def on_version(self, message):
        self.send_version()
        self.send_without_ping(msg_wtxidrelay())
        self.send_sendtxrcncl()


class ReconciliationInitiatorTest(ReconciliationTest):
    def set_test_params(self):
        super().set_test_params()

    def add_recon_peer(self, p2p_idx=0):
        return self.test_node.add_outbound_p2p_connection(TxReconTestP2PConn(), p2p_idx=p2p_idx, connection_type="outbound-reconciliation")

    def wait_for_reqtxrcncl(self, peer):
        """Wait for the peer to receive a REQTXRCNCL, check it is the only one pending, and return it."""
        self.wait_until(lambda: len(peer.last_reqtxrcncl) > 0)
        assert_equal(len(peer.last_reqtxrcncl), 1)
        return peer.last_reqtxrcncl.pop()

    def check_reconcildiff(self, peer, success, ask_shortids):
        """Wait for the peer to receive a RECONCILDIFF, and check it is the only one pending and its contents."""
        self.wait_until(lambda: len(peer.last_reconcildiff) > 0)
        assert_equal(len(peer.last_reconcildiff), 1)
        expected_diff = msg_reconcildiff()
        expected_diff.success = success
        expected_diff.ask_shortids = ask_shortids
        assert_equal(peer.last_reconcildiff.pop(), expected_diff)

    def send_sketch_from(self, peer, wtxids, capacity):
        """Send a sketch of the given transactions and capacity from the peer. Returns their short ids."""
        short_ids = [get_short_id(wtxid, peer.combined_salt) for wtxid in wtxids]
        peer.send_sketch(create_sketch(short_ids, capacity))
        return short_ids

    def test_reconciliation_initiator_flow_empty_sketch(self):
        self.log.info('Testing reconciliation flow sending an empty sketch')
        peer = self.add_recon_peer()
        _, node_unique_txs, _ = self.generate_txs(self.wallet, 0, 10, 0)

        # This bump also covers RECON_REQUEST_INTERVAL, so the node requests a reconciliation. The
        # transactions are in the peer's reconciliation set rather than announced.
        self.bump_mocktime_past_trickle(OUTBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        assert_equal(self.wait_for_reqtxrcncl(peer).set_size, len(node_unique_txs))
        assert_equal(peer.last_inv, [])

        # An empty sketch ends the round early: the node reports a failure and announces everything
        self.send_sketch_from(peer, [], capacity=0)
        self.check_reconcildiff(peer, success=0, ask_shortids=[])
        node_unique_wtxids = [tx.wtxid_int for tx in node_unique_txs]
        self.wait_for_inv(peer, node_unique_wtxids)
        self.request_transactions_from(peer, node_unique_wtxids)
        self.wait_for_txs(peer, node_unique_wtxids)

        self.test_node.disconnect_p2ps()

    def test_reconciliation_initiator_flow_decode_failure(self):
        self.log.info('Testing reconciliation flow when the sketch cannot be decoded')
        peer = self.add_recon_peer()

        # Both sides have transactions the other lacks, more than the sketch we'll send can decode
        mininode_unique_txs, node_unique_txs, _ = self.generate_txs(self.wallet, 5, 5, 0)
        self.bump_mocktime_past_trickle(OUTBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        self.wait_for_reqtxrcncl(peer)

        # The node reports the failure and announces everything it had for us
        with self.test_node.assert_debug_log(['has failed, announcing all']):
            self.send_sketch_from(peer, [tx.wtxid_int for tx in mininode_unique_txs], capacity=1)
            self.check_reconcildiff(peer, success=0, ask_shortids=[])
        self.wait_for_inv(peer, [tx.wtxid_int for tx in node_unique_txs])

        self.test_node.disconnect_p2ps()

    def test_reconciliation_initiator_flow_interleaved_txs(self):
        self.log.info('Testing reconciliation flow sending interleaved transactions')
        peers = [self.add_recon_peer(i) for i in range(3)]

        # The node has two transactions for each peer
        _, _, shared_txs = self.generate_txs(self.wallet, 0, 0, 2)
        shared_wtxids = [tx.wtxid_int for tx in shared_txs]
        self.bump_mocktime_past_trickle(OUTBOUND_INVENTORY_BROADCAST_INTERVAL)
        for peer in peers:
            peer.sync_with_ping()

        # Requests are scheduled every RECON_REQUEST_INTERVAL / len(peers). Wait for all of them.
        for peer in peers:
            self.test_node.bumpmocktime(math.ceil(RECON_REQUEST_INTERVAL / len(peers)) + 1)
            peer.sync_with_ping()
            assert_equal(self.wait_for_reqtxrcncl(peer).set_size, len(shared_txs))

        # Between the request and the sketch, the node receives transactions from the peers, which
        # leave its set for them:
        # - peer0 sends both, leaving the node's set empty, so the round ends early (failure)
        # - peer1 sends the first. The node's set matches the peer's sketch, which holds the second
        # - peer2 sends none. The node finds out the peer lacks the first, and announces it
        peers[0].send_txs_and_test(shared_txs, self.test_node)
        peers[1].send_txs_and_test(shared_txs[:1], self.test_node)
        for peer, sketch_wtxids, success in zip(peers, [[], shared_wtxids[1:], shared_wtxids[1:]], [0, 1, 1]):
            capacity = estimate_sketch_capacity(len(sketch_wtxids), len(shared_txs))
            self.send_sketch_from(peer, sketch_wtxids, capacity)
            self.check_reconcildiff(peer, success, ask_shortids=[])

        # Only peer2 gets an announcement. Pinging the others after it makes sure no announcement
        # for them is still in flight when we check.
        self.wait_for_inv(peers[2], shared_wtxids[:1])
        for peer in peers[:2]:
            peer.sync_with_ping()
            assert_equal(peer.last_inv, [])

        self.test_node.disconnect_p2ps()

    def test_reconciliation_initiator_protocol_violations(self):
        # Each case checks the specific log, so it cannot pass due to an unrelated disconnection
        self.log.info('Testing protocol violation: reconciliation messages from a peer that did not negotiate it')
        peer = self.test_node.add_outbound_p2p_connection(P2PDataStore(), p2p_idx=0)
        with self.test_node.assert_debug_log(['Peer is finalizing reconciliation but never registered']):
            peer.send_without_ping(msg_reconcildiff())
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending REQTXRCNCL as a responder')
        peer = self.add_recon_peer()
        with self.test_node.assert_debug_log(['Peer is requesting reconciliation but we are the initiator']):
            peer.send_reqtxrcncl(0)
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending SKETCH out of order')
        peer = self.add_recon_peer()
        with self.test_node.assert_debug_log(['in wrong reconciliation phase']):
            peer.send_sketch([])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending RECONCILDIFF as a responder')
        peer = self.add_recon_peer()
        with self.test_node.assert_debug_log(['Peer is finalizing reconciliation but we are the initiator']):
            peer.send_reconcildiff(True, [])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending a malformed SKETCH')
        peer = self.add_recon_peer()
        self.test_node.bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        peer.sync_with_ping()
        self.wait_for_reqtxrcncl(peer)
        with self.test_node.assert_debug_log(['Peer is sending a malformed sketch']):
            peer.send_sketch([0] * (BYTES_PER_SKETCH_CAPACITY - 1))
            peer.wait_for_disconnect()

    def test_reconciliation_initiator_oversized_sketch(self):
        self.log.info('Testing a SKETCH over the maximum capacity is handled, not a protocol violation')
        peer = self.add_recon_peer()
        # Give the node a transaction, so it has to decode the sketch rather than end the round early
        _, node_txs, _ = self.generate_txs(self.wallet, 0, 1, 0)
        self.bump_mocktime_past_trickle(OUTBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        assert_equal(self.wait_for_reqtxrcncl(peer).set_size, 1)

        # Our sketch is empty, so the difference is the node's transaction. That only the first
        # MAX_SKETCH_CAPACITY elements are decoded is checked in the unit tests.
        self.send_sketch_from(peer, [], capacity=MAX_SKETCH_CAPACITY + 1)
        self.check_reconcildiff(peer, success=1, ask_shortids=[])
        self.wait_for_inv(peer, [node_txs[0].wtxid_int])

        self.test_node.disconnect_p2ps()

    def test_reconciliation_initiator_pre_verack_peer_does_not_block_queue(self):
        self.log.info('Testing a peer withholding VERACK does not block reconciliation with other peers')
        # The stalling peer registers first. If that queued it, it would never be scheduled (peers
        # that have not completed the handshake are skipped) and would block every peer behind it.
        with self.test_node.assert_debug_log(["Register peer="], timeout=10):
            stalling_peer = self.test_node.add_outbound_p2p_connection(
                NoVerackTxReconP2PConn(), p2p_idx=0, connection_type="outbound-reconciliation", wait_for_verack=False)
        honest_peer = self.add_recon_peer(1)

        # The stalling peer is still within the handshake timeout when the honest one is due
        self.test_node.bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        honest_peer.sync_with_ping()
        self.wait_for_reqtxrcncl(honest_peer)
        assert stalling_peer.is_connected

        self.test_node.disconnect_p2ps()

    def test_reconciliation_initiator_flow(self, n_mininode, n_node, n_shared):
        self.log.info('Testing reconciliation flow')
        # As many peers as outbound reconciliation slots (MAX_OUTBOUND_RECONCILIATION_CONNECTIONS)
        peers = [self.add_recon_peer(i) for i in range(4)]

        # Sharing most of the transactions keeps the difference decodable
        mininode_unique_txs, node_unique_txs, shared_txs = self.generate_txs(
            self.wallet, n_mininode, n_node, n_shared)
        mininode_wtxids = [tx.wtxid_int for tx in mininode_unique_txs + shared_txs]
        node_unique_wtxids = [tx.wtxid_int for tx in node_unique_txs]

        # This bump also covers RECON_REQUEST_INTERVAL, so the first peer gets its request here
        self.bump_mocktime_past_trickle(OUTBOUND_INVENTORY_BROADCAST_INTERVAL)
        for peer in peers:
            peer.sync_with_ping()

        # Requests are scheduled every RECON_REQUEST_INTERVAL / len(peers). Wait for all of them.
        for peer in peers:
            self.test_node.bumpmocktime(math.ceil(RECON_REQUEST_INTERVAL / len(peers)))
            peer.sync_with_ping()
            assert_equal(self.wait_for_reqtxrcncl(peer).set_size, n_node + n_shared)

        # Send sketches of the capacity a real responder would have picked. The node decodes the
        # difference and asks for our unique transactions.
        capacity = estimate_sketch_capacity(len(mininode_wtxids), n_node + n_shared)
        for peer in peers:
            short_ids = self.send_sketch_from(peer, mininode_wtxids, capacity)
            self.check_reconcildiff(peer, success=1, ask_shortids=short_ids[:n_mininode])

        # The node announces its unique transactions only: it knows we have the shared ones
        for peer in peers:
            self.wait_for_inv(peer, node_unique_wtxids)
            self.request_transactions_from(peer, node_unique_wtxids)
            self.wait_for_txs(peer, node_unique_wtxids)
            # Send the node the transactions it asked for
            peer.send_txs_and_test(mininode_unique_txs, self.test_node)

    def run_test(self):
        self.test_node = self.nodes[0]
        self.test_node.setmocktime(int(time.time()))
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 512)

        self.test_reconciliation_initiator_flow_empty_sketch()
        self.test_reconciliation_initiator_flow_decode_failure()
        self.test_reconciliation_initiator_flow_interleaved_txs()
        self.test_reconciliation_initiator_protocol_violations()
        self.test_reconciliation_initiator_oversized_sketch()
        self.test_reconciliation_initiator_pre_verack_peer_does_not_block_queue()
        self.test_reconciliation_initiator_flow(3, 3, 20)


if __name__ == '__main__':
    ReconciliationInitiatorTest(__file__).main()
