#!/usr/bin/env python3
# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test REQTXRCNCL message
"""

import math
import time

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# Taken from txreconciliation_impl.h
RECON_REQUEST_INTERVAL = 30

class ReqTxrcnclReceiver(P2PInterface):
    def __init__(self):
        super().__init__(support_txrcncl=True)
        self.reqtxrcncl_msg_received = None

    def on_reqtxrcncl(self, message):
        self.reqtxrcncl_msg_received = message

class ReqTxRcnclTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-txreconciliation']]

    def add_recon_peer(self, p2p_idx):
        return self.nodes[0].add_outbound_p2p_connection(ReqTxrcnclReceiver(), p2p_idx=p2p_idx, connection_type="outbound-recon")

    def run_test(self):
        self.nodes[0].setmocktime(int(time.time()))

        self.log.info('REQTXRCNCL is not sent while in IBD')
        ibd_peer = self.add_recon_peer(0)
        self.nodes[0].bumpmocktime(RECON_REQUEST_INTERVAL + 1)
        ibd_peer.sync_with_ping()
        assert not ibd_peer.reqtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()
        self.generate(self.nodes[0], 1)  # leave IBD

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
        for peer in [recon_peer0, recon_peer2]:
            peer.sync_with_ping()
            assert not peer.reqtxrcncl_msg_received

        self.log.info('REQTXRCNCL are sent every RECON_REQUEST_INTERVAL divided by the number of peers')
        recon_peer1.reqtxrcncl_msg_received = None
        self.nodes[0].bumpmocktime(math.ceil(RECON_REQUEST_INTERVAL / 3) + 1)
        self.wait_until(lambda: recon_peer2.reqtxrcncl_msg_received)
        for peer in [recon_peer0, recon_peer1, fanout_peer]:
            peer.sync_with_ping()
            assert not peer.reqtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

if __name__ == '__main__':
    ReqTxRcnclTest(__file__).main()
