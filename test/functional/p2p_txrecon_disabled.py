#!/usr/bin/env python3
# Copyright (c) 2025-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test handling of reconciliation messages by a node without reconciliation support
"""

from test_framework.messages import (
    msg_reconcildiff,
    msg_reqsketchext,
    msg_reqtxrcncl,
    msg_sketch,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework


class TxReconDisabledTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        # No -txreconciliation

    def run_test(self):
        for message in (msg_reqtxrcncl(), msg_sketch(), msg_reqsketchext(), msg_reconcildiff()):
            msgtype = message.msgtype.decode()
            self.log.info(f"Sending {msgtype} to a node with reconciliation disabled gets us disconnected")
            peer = self.nodes[0].add_p2p_connection(P2PInterface())
            with self.nodes[0].assert_debug_log([f"{msgtype} received, but we don't have reconciliation enabled"]):
                peer.send_without_ping(message)
                peer.wait_for_disconnect()


if __name__ == '__main__':
    TxReconDisabledTest(__file__).main()
