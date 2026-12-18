#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test reconciliation-based transaction relay (node responds)"""

import time

from decimal import Decimal

from test_framework.messages import COIN, msg_feefilter, msg_reconcildiff, msg_reqsketchext, msg_reqtxrcncl, msg_sketch
from test_framework.p2p import P2PDataStore
from test_framework.p2p_txrecon import (
    BYTES_PER_SKETCH_CAPACITY,
    INBOUND_INVENTORY_BROADCAST_INTERVAL,
    TxReconTestP2PConn,
    bump_mocktime_past_trickle,
    create_colliding_txs,
    create_sketch,
    create_txs,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet


class ReconciliationResponderTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-txreconciliation']]

    def check_sketch(self, peer, wtxids):
        """Wait for the peer to receive a SKETCH, and check it is a sketch of the given transactions."""
        skdata = peer.wait_for_single("sketch").skdata
        capacity = len(skdata) // BYTES_PER_SKETCH_CAPACITY
        assert_greater_than(capacity, 0)
        assert_equal(skdata, create_sketch(peer.short_ids(wtxids), capacity))

    def check_empty_sketch(self, peer):
        assert_equal(peer.wait_for_single("sketch").skdata, b"")

    def test_empty_sketch(self):
        self.log.info('Testing reconciliation flow sending an empty REQTXRCNCL')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())

        # Give the node a transaction, so the empty sketch below is due to us announcing an empty
        # set rather than to the node having nothing to offer
        _, node_txs, _ = create_txs(self.wallet, self.node, 0, 1, 0)
        bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        peer.send_reqtxrcncl(0)
        self.check_empty_sketch(peer)

        # With nothing to decode we terminate with a failure, and the node announces everything
        peer.send_reconcildiff(False, [])
        peer.wait_for_announced([node_txs[0].wtxid_int])

        # The round is over, so a new request is answered (rather than being out of order)
        peer.send_reqtxrcncl(0)
        self.check_empty_sketch(peer)

        self.node.disconnect_p2ps()

    def test_interleaved_txs(self):
        self.log.info('Testing reconciliation flow sending interleaved transactions')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())

        # Sharing most of the transactions keeps the difference decodable
        peer_unique_txs, node_unique_txs, shared_txs = create_txs(self.wallet, self.node, 3, 3, 20)
        node_unique_wtxids = [tx.wtxid_int for tx in node_unique_txs]
        bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        # The peer announces one of the shared transactions, so the node takes it out of the
        # peer's set: there is nothing left to reconcile about it
        peer.announce_txs([shared_txs[0].wtxid_int])
        peer_set_size = len(peer_unique_txs + shared_txs) - 1

        peer.send_reqtxrcncl(peer_set_size)
        self.check_sketch(peer, [tx.wtxid_int for tx in node_unique_txs + shared_txs[1:]])

        # The node adds a new transaction to the peer's set after sending the sketch. It is not
        # part of the ongoing round, and must not be lost when the round is finalized.
        late_wtxid = peer_unique_txs[0].wtxid_int
        self.node.sendrawtransaction(peer_unique_txs[0].serialize().hex())
        bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        # After receiving the node's sketch, the peer announces one of the transactions in it. The
        # node now knows the peer has it, so it must leave it out of what it announces when the
        # round is finalized, even though the peer asks for it by short id
        peer.announce_txs(node_unique_wtxids[:1])

        # Request the transactions only the node has, and the late one. It was not sketched, so
        # asking for it has no effect
        peer.send_reconcildiff(True, node_unique_wtxids + [late_wtxid])
        peer.wait_for_announced_and_served(node_unique_wtxids[1:])
        # Send the rest of ours
        peer.send_txs_and_test(peer_unique_txs[1:], self.node)

        # The next round only holds the late transaction
        peer.send_reqtxrcncl(peer_set_size)
        self.check_sketch(peer, [late_wtxid])
        peer.send_reconcildiff(True, [late_wtxid])
        peer.wait_for_announced_and_served([late_wtxid])

        self.node.disconnect_p2ps()

    def test_protocol_violations(self):
        # Each case checks the specific log, so it cannot pass due to an unrelated disconnection
        self.log.info('Testing protocol violation: reconciliation messages from a peer that did not negotiate it')
        peer = self.node.add_p2p_connection(P2PDataStore())
        with self.node.assert_debug_log(['Peer is requesting reconciliation but never registered']):
            peer.send_without_ping(msg_reqtxrcncl())
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending multiple REQTXRCNCL without waiting for a response')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        with self.node.assert_debug_log(['Peer is requesting reconciliation before the previous round is over']):
            peer.send_reqtxrcncl(0)
            peer.send_reqtxrcncl(0)
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending SKETCH as initiator')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        with self.node.assert_debug_log(['Peer is sending a sketch but we are the responder']):
            peer.send_without_ping(msg_sketch())
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending RECONCILDIFF out of order')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        with self.node.assert_debug_log(['Peer is finalizing reconciliation before we sent a sketch']):
            peer.send_reconcildiff(True, [])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: claiming success after an empty sketch')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        peer.send_reqtxrcncl(0)
        self.check_empty_sketch(peer)
        with self.node.assert_debug_log(['claiming a successful reconciliation after we sent an empty sketch']):
            peer.send_reconcildiff(True, [])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending RECONCILDIFF with an invalid success field')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        peer.send_reqtxrcncl(0)
        self.check_empty_sketch(peer)
        with self.node.assert_debug_log(['Peer is finalizing reconciliation with an invalid success field']):
            peer.send_reconcildiff(2, [])
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: requesting more short ids than the sketch could have yielded')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        create_txs(self.wallet, self.node, 0, 1, 0)
        bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        peer.send_reqtxrcncl(1)
        capacity = len(peer.wait_for_single("sketch").skdata) // BYTES_PER_SKETCH_CAPACITY
        with self.node.assert_debug_log(['our sketch could have yielded']):
            peer.send_without_ping(msg_reconcildiff(success=1, ask_shortids=[1] * (capacity + 1)))
            peer.wait_for_disconnect()

        self.log.info('Testing protocol violation: sending REQSKETCHEXT, which is not supported')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        peer.send_reqtxrcncl(0)
        self.check_empty_sketch(peer)
        with self.node.assert_debug_log(["Peer is requesting a sketch extension, which we don't support"]):
            peer.send_without_ping(msg_reqsketchext())
            peer.wait_for_disconnect()

    def test_flow(self):
        self.log.info('Testing reconciliation flow')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())

        # Sharing most of the transactions keeps the difference decodable
        peer_unique_txs, node_unique_txs, shared_txs = create_txs(self.wallet, self.node, 3, 3, 20)
        node_unique_wtxids = [tx.wtxid_int for tx in node_unique_txs]
        bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()

        peer.send_reqtxrcncl(len(peer_unique_txs + shared_txs))
        self.check_sketch(peer, [tx.wtxid_int for tx in node_unique_txs + shared_txs])

        # Request the transactions only the node has
        peer.send_reconcildiff(True, node_unique_wtxids)
        peer.wait_for_announced_and_served(node_unique_wtxids)
        # Send ours
        peer.send_txs_and_test(peer_unique_txs, self.node)

        self.node.disconnect_p2ps()

    def test_mempool_removal(self):
        self.log.info('Testing that transactions leaving the mempool leave the reconciliation set')
        def mine(utxos):
            self.generate(self.wallet, 1)

        def replace(utxos):
            for utxo in utxos:
                self.node.sendrawtransaction(self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=Decimal("0.01"))["hex"])

        for remove in (mine, replace):
            # Two peers get the same transactions. peer0 shows they entered the reconciliation sets.
            # peer1 doesn't reconcile until they are removed, so only that can have emptied its set.
            peer0 = self.node.add_p2p_connection(TxReconTestP2PConn())
            peer1 = self.node.add_p2p_connection(TxReconTestP2PConn())

            utxos = [self.wallet.get_utxo() for _ in range(5)]
            txs = [self.wallet.create_self_transfer(utxo_to_spend=utxo) for utxo in utxos]
            for tx in txs:
                self.node.sendrawtransaction(tx["hex"])
            bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
            peer0.sync_with_ping()
            peer1.sync_with_ping()
            peer0.send_reqtxrcncl(len(txs))
            self.check_sketch(peer0, [tx["tx"].wtxid_int for tx in txs])

            remove(utxos)
            # The sets are updated from a validation interface callback
            self.node.syncwithvalidationinterfacequeue()

            # We claim a non-empty set, so an empty sketch can only mean the node's set is empty
            peer1.send_reqtxrcncl(len(txs))
            self.check_empty_sketch(peer1)

            # Transactions removed after being sketched are not announced when the round is
            # finalized. peer0 was sent the sketch before the removal, and a failed round would
            # otherwise announce all of them
            peer0.send_reconcildiff(False, [])
            peer0.sync_with_ping()
            assert_equal(peer0.received["inv"], [])

            self.node.disconnect_p2ps()
            # Confirm what is left in the mempool, so it does not show up in later tests
            self.generate(self.wallet, 1)

    def test_short_id_collision(self):
        self.log.info('Testing that transactions with colliding short ids are announced instead of reconciled')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())
        txs = create_colliding_txs(self.wallet, peer)
        for tx in txs:
            self.node.sendrawtransaction(tx.serialize().hex())

        # Neither of them can be reconciled, so both are announced and the set is left empty
        bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.wait_for_announced([tx.wtxid_int for tx in txs])
        peer.send_reqtxrcncl(len(txs))
        self.check_empty_sketch(peer)

        self.node.disconnect_p2ps()

    def test_feefilter(self):
        self.log.info('Testing that the fee filter is applied to post-reconciliation announcements')
        peer = self.node.add_p2p_connection(TxReconTestP2PConn())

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
        for tx in all_txs:
            self.node.sendrawtransaction(tx.serialize().hex())

        # Let the transactions reach the peer's reconciliation set before setting the filter, so
        # they are filtered when announced after reconciling rather than on their way into the set
        bump_mocktime_past_trickle(self.node, INBOUND_INVENTORY_BROADCAST_INTERVAL)
        peer.sync_with_ping()
        peer.send_and_ping(msg_feefilter(feerate=5 * 1000))

        all_wtxids = [tx.wtxid_int for tx in all_txs]
        peer.send_reqtxrcncl(1)
        self.check_sketch(peer, all_wtxids)

        # We ask for everything, but only the transactions paying at least the filter rate are announced
        peer.send_reconcildiff(True, all_wtxids)
        peer.wait_for_announced([at_limit.wtxid_int, above.wtxid_int, child.wtxid_int])

        self.node.disconnect_p2ps()

    def run_test(self):
        self.node = self.nodes[0]
        self.node.setmocktime(int(time.time()))
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 512)

        self.test_empty_sketch()
        self.test_interleaved_txs()
        self.test_protocol_violations()
        self.test_flow()
        self.test_mempool_removal()
        self.test_short_id_collision()
        self.test_feefilter()


if __name__ == '__main__':
    ReconciliationResponderTest(__file__).main()
