#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test reconciliation-based transaction relay (node responds)"""

import time

from decimal import Decimal

from test_framework.messages import COIN, SEQUENCE_FINAL, hash256, msg_feefilter, msg_reqtxrcncl
from test_framework.p2p import P2PDataStore
from test_framework.p2p_txrecon import (
    INBOUND_INVENTORY_BROADCAST_INTERVAL,
    ReconciliationTest,
    TxReconTestP2PConn,
    create_sketch,
    estimate_sketch_capacity,
    get_short_id,
)
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class ReconciliationResponderTest(ReconciliationTest):
    def set_test_params(self):
        super().set_test_params()

    def wait_for_sketch(self, peer):
        """Wait for the peer to receive a SKETCH, check it is the only one pending, and return its data."""
        self.wait_until(lambda: len(peer.last_sketch) > 0)
        assert_equal(len(peer.last_sketch), 1)
        return peer.last_sketch.pop().skdata

    def check_sketch(self, peer, expected_wtxids, claimed_set_size):
        """
        Wait for the peer to receive a SKETCH, and check it is the exact one a node holding the expected
        transactions sends (same contents and capacity) when requested with the claimed set size.
        """
        expected_short_ids = [get_short_id(wtxid, peer.combined_salt) for wtxid in expected_wtxids]
        expected_capacity = estimate_sketch_capacity(len(expected_wtxids), claimed_set_size)
        assert_equal(self.wait_for_sketch(peer), create_sketch(expected_short_ids, expected_capacity))

    def send_reconcildiff_from(self, peer, success, wtxids_to_request):
        """Send a RECONCILDIFF from the peer, asking for the given transactions by short id."""
        peer.send_reconcildiff(success, [get_short_id(wtxid, peer.combined_salt) for wtxid in wtxids_to_request])

    def test_reconciliation_responder_flow_empty_sketch(self):
        self.log.info('Testing reconciliation flow sending an empty REQTXRCNCL')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())

        # Give the node a transaction, so the empty sketch below is due to us announcing an empty
        # set rather than to the node having nothing to offer
        _, node_txs, _ = self.generate_txs(self.wallet, 0, 1, 0)
        self.bump_mocktime_past_trickle(INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        peer.send_reqtxrcncl(0)
        assert_equal(self.wait_for_sketch(peer), [])

        # With nothing to decode we terminate with a failure, and the node announces everything
        self.send_reconcildiff_from(peer, False, [])
        self.wait_for_inv(peer, [node_txs[0].wtxid_int])

        # The round is over, so a new request is answered (rather than being out of order)
        peer.send_reqtxrcncl(0)
        assert_equal(self.wait_for_sketch(peer), [])

        self.test_node.disconnect_p2ps()

    def test_reconciliation_responder_flow_interleaved_txs(self):
        self.log.info('Testing reconciliation flow sending interleaved transactions')

        # A second inbound, to hand the node a transaction that does not come from the peer we
        # are reconciling with
        tx_submitter = self.test_node.add_p2p_connection(P2PDataStore())
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())

        # Sharing most of the transactions keeps the difference decodable
        n_mininode, n_node, n_shared = 3, 3, 20
        mininode_unique_txs, node_unique_txs, shared_txs = self.generate_txs(self.wallet, n_mininode, n_node, n_shared)
        node_unique_wtxids = [tx.wtxid_int for tx in node_unique_txs]
        self.bump_mocktime_past_trickle(INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        # The peer announces one of the shared transactions, so the node takes it out of the
        # peer's set: there is nothing left to reconcile about it
        peer.send_inv([shared_txs[0].wtxid_int])
        peer.sync_with_ping()
        node_set_wtxids = [tx.wtxid_int for tx in node_unique_txs + shared_txs[1:]]
        mininode_set_size = n_mininode + n_shared - 1

        peer.send_reqtxrcncl(mininode_set_size)
        self.check_sketch(peer, node_set_wtxids, mininode_set_size)

        # The node adds a new transaction to the peer's set after sending the sketch. It is not
        # part of the ongoing round, and must not be lost when the round is finalized.
        late_wtxid = mininode_unique_txs[0].wtxid_int
        tx_submitter.send_txs_and_test(mininode_unique_txs[:1], self.test_node, success=True)
        self.bump_mocktime_past_trickle(INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        # Request the transactions only the node has
        self.send_reconcildiff_from(peer, True, node_unique_wtxids)
        self.wait_for_inv(peer, node_unique_wtxids)
        self.request_transactions_from(peer, node_unique_wtxids)
        self.wait_for_txs(peer, node_unique_wtxids)
        # Send the rest of ours
        peer.send_txs_and_test(mininode_unique_txs[1:], self.test_node)

        # The next round only holds the late transaction
        peer.send_reqtxrcncl(mininode_set_size)
        self.check_sketch(peer, [late_wtxid], mininode_set_size)
        self.send_reconcildiff_from(peer, True, [late_wtxid])
        self.wait_for_inv(peer, [late_wtxid])
        self.request_transactions_from(peer, [late_wtxid])
        self.wait_for_txs(peer, [late_wtxid])

        self.test_node.disconnect_p2ps()

    def test_reconciliation_responder_protocol_violations(self):
        # Each case checks the specific log, so it cannot pass due to an unrelated disconnection
        self.log.info('Testing protocol violation: reconciliation messages from a peer that did not negotiate it')
        peer = self.test_node.add_p2p_connection(P2PDataStore())
        with self.test_node.assert_debug_log(['Peer is requesting reconciliation but never registered']):
            peer.send_without_ping(msg_reqtxrcncl())
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending multiple REQTXRCNCL without waiting for a response')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())
        with self.test_node.assert_debug_log(['Peer is requesting reconciliation out of order']):
            peer.send_reqtxrcncl(0)
            peer.send_reqtxrcncl(0)
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending SKETCH as initiator')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())
        with self.test_node.assert_debug_log(['Peer is sending a sketch but we are the responder']):
            peer.send_sketch([])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending RECONCILDIFF out of order')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())
        with self.test_node.assert_debug_log(['Peer is finalizing reconciliation out of order']):
            self.send_reconcildiff_from(peer, True, [])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: claiming success after an empty sketch')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())
        peer.send_reqtxrcncl(0)
        assert_equal(self.wait_for_sketch(peer), [])
        with self.test_node.assert_debug_log(['claiming a successful reconciliation after we sent an empty sketch']):
            self.send_reconcildiff_from(peer, True, [])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending RECONCILDIFF with an invalid success field')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())
        peer.send_reqtxrcncl(0)
        assert_equal(self.wait_for_sketch(peer), [])
        with self.test_node.assert_debug_log(['Peer is finalizing reconciliation with an invalid success field']):
            self.send_reconcildiff_from(peer, 2, [])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending REQSKETCHEXT, which is not supported')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())
        peer.send_reqtxrcncl(0)
        self.wait_for_sketch(peer)
        with self.test_node.assert_debug_log(["Peer is requesting a sketch extension, which we don't support"]):
            peer.send_reqsketchext()
            peer.wait_for_disconnect()

    def test_reconciliation_responder_flow(self, n_mininode, n_node, n_shared):
        self.log.info('Testing reconciliation flow')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())

        # Sharing most of the transactions keeps the difference decodable
        mininode_unique_txs, node_unique_txs, shared_txs = self.generate_txs(self.wallet, n_mininode, n_node, n_shared)
        node_set_wtxids = [tx.wtxid_int for tx in node_unique_txs + shared_txs]
        node_unique_wtxids = [tx.wtxid_int for tx in node_unique_txs]
        mininode_set_size = n_mininode + n_shared

        self.bump_mocktime_past_trickle(INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        peer.send_reqtxrcncl(mininode_set_size)
        self.check_sketch(peer, node_set_wtxids, mininode_set_size)

        # Request the transactions only the node has
        self.send_reconcildiff_from(peer, True, node_unique_wtxids)
        self.wait_for_inv(peer, node_unique_wtxids)
        self.request_transactions_from(peer, node_unique_wtxids)
        self.wait_for_txs(peer, node_unique_wtxids)
        # Send ours
        peer.send_txs_and_test(mininode_unique_txs, self.test_node)

        self.test_node.disconnect_p2ps()

    def test_reconciliation_responder_mempool_removal(self):
        self.log.info('Testing that transactions leaving the mempool leave the reconciliation set')
        def mine(utxos):
            self.generate(self.wallet, 1)

        def replace(utxos):
            for utxo in utxos:
                self.test_node.sendrawtransaction(self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=Decimal("0.01"))["hex"])

        for remove in (mine, replace):
            # Two peers get the same transactions. peer0 shows they entered the reconciliation sets.
            # peer1 doesn't reconcile until they are removed, so only that can have emptied its set.
            peer0 = self.test_node.add_p2p_connection(TxReconTestP2PConn())
            peer1 = self.test_node.add_p2p_connection(TxReconTestP2PConn())

            utxos = [self.wallet.get_utxo() for _ in range(5)]
            txs = [self.wallet.create_self_transfer(utxo_to_spend=utxo) for utxo in utxos]
            for tx in txs:
                self.test_node.sendrawtransaction(tx["hex"])
            self.bump_mocktime_past_trickle(INBOUND_INVENTORY_BROADCAST_INTERVAL)
            peer0.sync_with_ping()
            peer1.sync_with_ping()
            peer0.send_reqtxrcncl(len(txs))
            self.check_sketch(peer0, [tx["tx"].wtxid_int for tx in txs], len(txs))

            remove(utxos)
            # The sets are updated from a validation interface callback
            self.test_node.syncwithvalidationinterfacequeue()

            # We claim a non-empty set, so an empty sketch can only mean the node's set is empty
            peer1.send_reqtxrcncl(len(txs))
            assert_equal(self.wait_for_sketch(peer1), [])

            self.test_node.disconnect_p2ps()
            # Confirm what is left in the mempool, so it does not show up in later tests
            self.generate(self.wallet, 1)

    def test_reconciliation_responder_short_id_collision(self):
        self.log.info('Testing that transactions with colliding short ids are announced instead of reconciled')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())

        # Find two transactions whose short ids collide on this connection. With every input
        # final the locktime is not enforced, so changing it yields as many valid variants of
        # a transaction as we need.
        txs = [self.wallet.create_self_transfer(sequence=SEQUENCE_FINAL)["tx"] for _ in range(2)]
        serialized = [tx.serialize_with_witness()[:-4] for tx in txs]
        seen = [{}, {}]  # short id -> locktime, for each transaction
        collision = None
        locktime = 0
        while collision is None:
            locktime += 1
            for i in range(2):
                wtxid = int.from_bytes(hash256(serialized[i] + locktime.to_bytes(4, "little")), "little")
                short_id = get_short_id(wtxid, peer.combined_salt)
                seen[i][short_id] = locktime
                if short_id in seen[1 - i]:
                    collision = short_id
        for i in range(2):
            txs[i].nLockTime = seen[i][collision]
        wtxids = [tx.wtxid_int for tx in txs]
        assert_equal(get_short_id(wtxids[0], peer.combined_salt), get_short_id(wtxids[1], peer.combined_salt))

        tx_submitter = self.test_node.add_p2p_connection(P2PDataStore())
        tx_submitter.send_txs_and_test(txs, self.test_node, success=True)
        # Neither of them can be reconciled, so both are announced and the set is left empty
        self.bump_mocktime_past_trickle(INBOUND_INVENTORY_BROADCAST_INTERVAL)
        self.wait_for_inv(peer, wtxids)
        peer.send_reqtxrcncl(len(txs))
        assert_equal(self.wait_for_sketch(peer), [])

        self.test_node.disconnect_p2ps()

    def test_reconciliation_responder_feefilter(self):
        self.log.info('Testing that the fee filter is applied to post-reconciliation announcements')
        peer = self.test_node.add_p2p_connection(TxReconTestP2PConn())

        # Three transactions: below, at, and above the filter (all above the minimum relay fee)
        vsize = 200
        filter_fee = 5 * vsize
        below = self.wallet.create_self_transfer(target_vsize=vsize, fee=Decimal(3 * vsize) / COIN)["tx"]
        at_limit = self.wallet.create_self_transfer(target_vsize=vsize, fee=Decimal(filter_fee) / COIN)["tx"]
        above = self.wallet.create_self_transfer(target_vsize=vsize, fee=Decimal(10 * vsize) / COIN)["tx"]

        # A low fee parent with a high fee child. The parent is filtered out, which must not stop
        # the child behind it.
        parent_utxo = self.wallet.create_self_transfer(target_vsize=vsize, fee=Decimal(3 * vsize) / COIN)
        parent = parent_utxo["tx"]
        child = self.wallet.create_self_transfer(utxo_to_spend=parent_utxo["new_utxo"], target_vsize=vsize,
                                                fee=Decimal(20 * vsize) / COIN)["tx"]

        all_txs = [below, at_limit, above, parent, child]
        tx_submitter = self.test_node.add_p2p_connection(P2PDataStore())
        tx_submitter.send_txs_and_test(all_txs, self.test_node, success=True)
        tx_submitter.peer_disconnect()

        # Let the transactions reach the peer's reconciliation set before setting the filter, so
        # they are filtered when announced after reconciling rather than on their way into the set
        self.bump_mocktime_past_trickle(INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        peer.send_and_ping(msg_feefilter(feerate=5 * 1000))

        all_wtxids = [tx.wtxid_int for tx in all_txs]
        peer.send_reqtxrcncl(1)
        self.check_sketch(peer, all_wtxids, 1)

        # We ask for everything, but only the transactions paying at least the filter rate are announced
        self.send_reconcildiff_from(peer, True, all_wtxids)
        self.wait_for_inv(peer, [at_limit.wtxid_int, above.wtxid_int, child.wtxid_int])

        self.test_node.disconnect_p2ps()

    def run_test(self):
        self.test_node = self.nodes[0]
        self.test_node.setmocktime(int(time.time()))
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 512)

        self.test_reconciliation_responder_flow_empty_sketch()
        self.test_reconciliation_responder_flow_interleaved_txs()
        self.test_reconciliation_responder_protocol_violations()
        self.test_reconciliation_responder_flow(3, 3, 20)
        self.test_reconciliation_responder_mempool_removal()
        self.test_reconciliation_responder_short_id_collision()
        self.test_reconciliation_responder_feefilter()


if __name__ == '__main__':
    ReconciliationResponderTest(__file__).main()
