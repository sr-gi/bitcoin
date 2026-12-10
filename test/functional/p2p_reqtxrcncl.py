#!/usr/bin/env python3
# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test REQTXRCNCL message
"""

import math
import time

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

# Taken from txreconciliation_impl.h
RECON_REQUEST_INTERVAL = 30

class ReqTxrcnclReceiver(P2PInterface):
    def __init__(self):
        super().__init__(support_txrcncl=True)
        self.reqtxrcncl_msg_received = None
        self.received_inv_items = 0

    def on_inv(self, message):
        self.received_inv_items += len(message.inv)
        super().on_inv(message)

    def on_reqtxrcncl(self, message):
        self.reqtxrcncl_msg_received = message

class ReqTxRcnclTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [['-txreconciliation']]

    def add_recon_peer(self, p2p_idx):
        return self.nodes[0].add_outbound_p2p_connection(ReqTxrcnclReceiver(), p2p_idx=p2p_idx, connection_type="outbound-reconciliation")

    def run_test(self):
        self.nodes[0].setmocktime(int(time.time()))
        self.generate(self.nodes[0], COINBASE_MATURITY) # mature coinbase UTXO used later

        self.log.info('REQTXRCNCL is not sent to outbound fanout peers, even if they signal reconciliation support')
        fanout_peer = self.nodes[0].add_outbound_p2p_connection(ReqTxrcnclReceiver(), p2p_idx=0)
        self.nodes[0].bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        fanout_peer.sync_with_ping()
        assert not fanout_peer.reqtxrcncl_msg_received

        self.log.info('REQTXRCNCL is sent to an outbound reconciliation peer after RECON_REQUEST_INTERVAL')
        recon_peer0 = self.add_recon_peer(1)
        self.nodes[0].bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        self.wait_until(lambda: recon_peer0.reqtxrcncl_msg_received)
        # There are no transactions to reconcile. q is ceil(0.25 * 32767), rounded up as BIP-330 requires.
        assert_equal(recon_peer0.reqtxrcncl_msg_received.set_size, 0)
        assert_equal(recon_peer0.reqtxrcncl_msg_received.q, 8192)

        self.log.info('A peer with a pending reconciliation does not get another REQTXRCNCL, nor delays the next peer')
        recon_peer0.reqtxrcncl_msg_received = None
        recon_peer1 = self.add_recon_peer(2)
        recon_peer2 = self.add_recon_peer(3)
        # The next request was scheduled a whole RECON_REQUEST_INTERVAL after recon_peer0's, as it
        # was the only peer then. recon_peer0 is first in the queue, but has not answered yet, so
        # the turn goes to recon_peer1.
        self.nodes[0].bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        self.wait_until(lambda: recon_peer1.reqtxrcncl_msg_received)
        assert not recon_peer0.reqtxrcncl_msg_received
        assert not recon_peer2.reqtxrcncl_msg_received

        self.log.info('REQTXRCNCL are sent every RECON_REQUEST_INTERVAL divided by the number of peers')
        recon_peer1.reqtxrcncl_msg_received = None
        self.nodes[0].bumpmocktime(math.ceil(RECON_REQUEST_INTERVAL / 3) + 1)
        self.wait_until(lambda: recon_peer2.reqtxrcncl_msg_received)
        assert not recon_peer0.reqtxrcncl_msg_received
        assert not recon_peer1.reqtxrcncl_msg_received
        assert not fanout_peer.reqtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info('Transactions go to the reconciliation sets rather than being announced')
        recon_peers = [self.add_recon_peer(4), self.add_recon_peer(5)]
        wallet = MiniWallet(self.nodes[0])
        utxos = wallet.get_utxos()
        for utxo in utxos:
            # We want all transactions to be childless.
            wallet.send_self_transfer(from_node=self.nodes[0], utxo_to_spend=utxo)

        # With all peers disconnected, the schedule starts over: a whole RECON_REQUEST_INTERVAL for
        # the first request, and half of it (two peers) for the second.
        self.nodes[0].bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        self.wait_until(lambda: recon_peers[0].reqtxrcncl_msg_received)
        self.nodes[0].bumpmocktime(math.ceil(RECON_REQUEST_INTERVAL / 2) + 1)
        self.wait_until(lambda: recon_peers[1].reqtxrcncl_msg_received)

        for peer in recon_peers:
            assert_equal(peer.reqtxrcncl_msg_received.set_size, len(utxos))
            peer.sync_with_ping()
            assert_equal(peer.received_inv_items, 0)

if __name__ == '__main__':
    ReqTxRcnclTest(__file__).main()
