#!/usr/bin/env python3
# Copyright (c) 2022-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test SENDTXRCNCL message
"""

import time

from test_framework.messages import (
    msg_sendtxrcncl,
    msg_verack,
    msg_version,
    msg_wtxidrelay,
    NODE_BLOOM,
)
from test_framework.p2p import (
    P2PInterface,
    P2P_SERVICES,
    P2P_SUBVERSION,
    P2P_VERSION,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_not_equal,
)

class PeerNoVerack(P2PInterface):
    def __init__(self, wtxidrelay=True):
        super().__init__(wtxidrelay=wtxidrelay)

    def on_version(self, message):
        # Avoid sending verack in response to version.
        # When calling add_p2p_connection, wait_for_verack=False must be set (see
        # comment in add_p2p_connection).
        self.send_version()
        if message.nVersion >= 70016 and self.wtxidrelay:
            self.send_without_ping(msg_wtxidrelay())

# With the -maxconnections=76 the test framework sets there are 61 inbound slots, half of which
# may relay transactions.
MAX_TX_RELAY_INBOUND_PEERS = 30
# The node allows up to 30 inbound reconciliation peers, but no more than a third of its
# tx-relaying inbound slots (see MaxInboundReconciliationPeers in net_processing.cpp).
MAX_INBOUND_RECONCILIATION_PEERS = MAX_TX_RELAY_INBOUND_PEERS // 3
# Taken from txreconciliation_impl.h
INBOUND_RECON_STALE_TIMEOUT = 120

class SendTxrcnclReceiver(P2PInterface):
    def __init__(self):
        super().__init__()
        self.sendtxrcncl_msg_received = None

    def on_sendtxrcncl(self, message):
        self.sendtxrcncl_msg_received = message


class SendTxrcnclNegotiator(SendTxrcnclReceiver):
    """Negotiates reconciliation. If send_verack is False, it never completes the handshake."""
    def __init__(self, send_verack=True):
        super().__init__()
        self.send_verack = send_verack

    def on_version(self, message):
        self.send_version()
        self.send_without_ping(msg_wtxidrelay())
        self.send_without_ping(create_sendtxrcncl_msg())
        if self.send_verack:
            self.send_without_ping(msg_verack())


class P2PFeelerReceiver(SendTxrcnclReceiver):
    def on_version(self, message):
        # feeler connections can not send any message other than their own version
        self.send_version()


class PeerTrackMsgOrder(P2PInterface):
    def __init__(self):
        super().__init__()
        self.messages = []

    def on_message(self, message):
        super().on_message(message)
        self.messages.append(message)

def create_sendtxrcncl_msg():
    sendtxrcncl_msg = msg_sendtxrcncl()
    sendtxrcncl_msg.version = 1
    sendtxrcncl_msg.salt = 2
    return sendtxrcncl_msg

class SendTxRcnclTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [['-txreconciliation']]

    def add_inbound_negotiator(self, *, send_verack=True, wait_for_verack=True):
        return self.nodes[0].add_p2p_connection(SendTxrcnclNegotiator(send_verack), send_version=True, wait_for_verack=wait_for_verack)

    def add_regular_peers_up_to_tx_relay_capacity(self):
        """Inbound peers that do not negotiate reconciliation, to use up the tx-relay capacity
        that MAX_INBOUND_RECONCILIATION_PEERS reconciliation peers leave."""
        return [self.nodes[0].add_p2p_connection(SendTxrcnclReceiver())
                for _ in range(MAX_TX_RELAY_INBOUND_PEERS - MAX_INBOUND_RECONCILIATION_PEERS)]

    def disconnect_p2ps_and_wait_for_slots(self):
        # Slots are released when a peer is finalized, which may happen after disconnect_p2ps returns
        finalized = [f"Cleared nodestate for peer={peer['id']}\n" for peer in self.nodes[0].getpeerinfo()]
        with self.nodes[0].assert_debug_log(finalized, timeout=30):
            self.nodes[0].disconnect_p2ps()

    def run_test(self):
        # Check everything concerning *sending* SENDTXRCNCL
        # First, *sending* to *inbound*.
        self.log.info('SENDTXRCNCL sent to an inbound')
        peer = self.nodes[0].add_p2p_connection(SendTxrcnclReceiver(), send_version=True, wait_for_verack=True)
        assert peer.sendtxrcncl_msg_received
        assert_equal(peer.sendtxrcncl_msg_received.version, 1)
        self.nodes[0].disconnect_p2ps()

        self.log.info('Inbound peers that negotiate reconciliation take a slot, up to the limit')
        peers = [self.add_inbound_negotiator() for _ in range(MAX_INBOUND_RECONCILIATION_PEERS)]
        # With no slots left, peers are still offered reconciliation. Those that do not negotiate
        # are accepted as regular peers.
        regular_peers = self.add_regular_peers_up_to_tx_relay_capacity()
        assert all(peer.sendtxrcncl_msg_received for peer in regular_peers)
        # One that negotiates needs the slot of another peer. With this few of them they are all
        # protected from eviction, so it is disconnected, since the negotiation cannot be undone.
        with self.nodes[0].assert_debug_log(['no inbound reconciliation slots left']):
            self.add_inbound_negotiator(wait_for_verack=False).wait_for_disconnect()
        # No other peer is affected, even with no tx-relay capacity left: a peer we disconnect
        # does not evict anyone
        for peer in peers + regular_peers:
            peer.sync_with_ping()
        self.disconnect_p2ps_and_wait_for_slots()

        self.log.info('An inbound peer that has stopped reconciling is the first to lose its slot')
        self.nodes[0].setmocktime(int(time.time()))
        stalest_peer = self.add_inbound_negotiator()
        self.nodes[0].bumpmocktime(1)
        peers = [self.add_inbound_negotiator() for _ in range(MAX_INBOUND_RECONCILIATION_PEERS - 1)]
        peers += self.add_regular_peers_up_to_tx_relay_capacity()
        # None of them has reconciled, so they all become stale. The first one has been so for longer.
        self.nodes[0].bumpmocktime(INBOUND_RECON_STALE_TIMEOUT + 1)
        with self.nodes[0].assert_debug_log(['evicting stale inbound reconciliation peer']):
            self.add_inbound_negotiator()
            stalest_peer.wait_for_disconnect()
        # Evicting it also made room among the tx-relaying peers, so nobody else is evicted
        for peer in peers:
            peer.sync_with_ping()
        self.disconnect_p2ps_and_wait_for_slots()
        self.nodes[0].setmocktime(0)

        self.log.info('Slots are released on disconnection, and not taken before the handshake completes')
        # These negotiate reconciliation but withhold VERACK, so they must not take any slot
        stalling_peers = []
        for _ in range(MAX_INBOUND_RECONCILIATION_PEERS):
            with self.nodes[0].assert_debug_log(['Register peer='], timeout=30):
                stalling_peers.append(self.add_inbound_negotiator(send_verack=False, wait_for_verack=False))
        # Every slot is available, including the ones the peers of the previous case held
        peers = [self.add_inbound_negotiator() for _ in range(MAX_INBOUND_RECONCILIATION_PEERS)]
        for peer in peers:
            peer.sync_with_ping()
        assert all(peer.is_connected for peer in stalling_peers)
        self.disconnect_p2ps_and_wait_for_slots()

        self.log.info('A peer with the noban permission never loses its slot to another one')
        self.restart_node(0, ["-txreconciliation", "-whitelist=noban@127.0.0.1"])
        self.nodes[0].setmocktime(int(time.time()))
        peers = [self.add_inbound_negotiator() for _ in range(MAX_INBOUND_RECONCILIATION_PEERS)]
        self.nodes[0].bumpmocktime(INBOUND_RECON_STALE_TIMEOUT + 1)
        with self.nodes[0].assert_debug_log(['no inbound reconciliation slots left']):
            self.add_inbound_negotiator(wait_for_verack=False).wait_for_disconnect()
        for peer in peers:
            peer.sync_with_ping()
        self.disconnect_p2ps_and_wait_for_slots()
        self.restart_node(0, ["-txreconciliation"])

        self.log.info('SENDTXRCNCL should be sent before VERACK')
        peer = self.nodes[0].add_p2p_connection(PeerTrackMsgOrder(), send_version=True, wait_for_verack=True)
        peer.wait_for_verack()
        verack_index = [i for i, msg in enumerate(peer.messages) if msg.msgtype == b'verack'][0]
        sendtxrcncl_index = [i for i, msg in enumerate(peer.messages) if msg.msgtype == b'sendtxrcncl'][0]
        assert sendtxrcncl_index < verack_index
        self.nodes[0].disconnect_p2ps()

        self.log.info('SENDTXRCNCL on pre-WTXID version should not be sent')
        peer = self.nodes[0].add_p2p_connection(SendTxrcnclReceiver(), send_version=False, wait_for_verack=False)
        pre_wtxid_version_msg = msg_version()
        pre_wtxid_version_msg.nVersion = 70015
        pre_wtxid_version_msg.strSubVer = P2P_SUBVERSION
        pre_wtxid_version_msg.nServices = P2P_SERVICES
        pre_wtxid_version_msg.relay = 1
        peer.send_without_ping(pre_wtxid_version_msg)
        peer.wait_for_verack()
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info('SENDTXRCNCL on lowest WTXID version should be sent')
        peer = self.nodes[0].add_p2p_connection(SendTxrcnclReceiver(), send_version=False, wait_for_verack=False)
        wtxid_version_msg = msg_version()
        wtxid_version_msg.nVersion = 70016
        wtxid_version_msg.strSubVer = P2P_SUBVERSION
        wtxid_version_msg.nServices = P2P_SERVICES
        wtxid_version_msg.relay = 1
        peer.send_without_ping(wtxid_version_msg)
        peer.wait_for_verack()
        assert peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info('SENDTXRCNCL for fRelay=false should not be sent')
        peer = self.nodes[0].add_p2p_connection(SendTxrcnclReceiver(), send_version=False, wait_for_verack=False)
        no_txrelay_version_msg = msg_version()
        no_txrelay_version_msg.nVersion = P2P_VERSION
        no_txrelay_version_msg.strSubVer = P2P_SUBVERSION
        no_txrelay_version_msg.nServices = P2P_SERVICES
        no_txrelay_version_msg.relay = 0
        peer.send_without_ping(no_txrelay_version_msg)
        peer.wait_for_verack()
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info('SENDTXRCNCL for fRelay=false should not be sent (with NODE_BLOOM offered)')
        self.restart_node(0, ["-peerbloomfilters", "-txreconciliation"])
        peer = self.nodes[0].add_p2p_connection(SendTxrcnclReceiver(), send_version=False, wait_for_verack=False)
        no_txrelay_version_msg = msg_version()
        no_txrelay_version_msg.nVersion = P2P_VERSION
        no_txrelay_version_msg.strSubVer = P2P_SUBVERSION
        no_txrelay_version_msg.nServices = P2P_SERVICES
        no_txrelay_version_msg.relay = 0
        peer.send_without_ping(no_txrelay_version_msg)
        peer.wait_for_verack()
        assert_not_equal(peer.nServices & NODE_BLOOM, 0)
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        # Now, *sending* to *outbound*.
        self.log.info('SENDTXRCNCL sent to an outbound reconciliation peer')
        peer = self.nodes[0].add_outbound_p2p_connection(
            SendTxrcnclNegotiator(), wait_for_verack=True, p2p_idx=0, connection_type="outbound-recon")
        assert_equal(self.nodes[0].getpeerinfo()[-1]["connection_type"], "outbound-recon")
        assert peer.sendtxrcncl_msg_received
        assert_equal(peer.sendtxrcncl_msg_received.version, 1)
        self.nodes[0].disconnect_p2ps()

        self.log.info('An outbound reconciliation peer that does not negotiate is disconnected')
        # The slot only exists to reconcile, so it is freed up for another peer
        with self.nodes[0].assert_debug_log(["reconciliation was not negotiated"]):
            peer = self.nodes[0].add_outbound_p2p_connection(
                SendTxrcnclReceiver(), wait_for_verack=False, wait_for_disconnect=True,
                p2p_idx=1, connection_type="outbound-recon")
        assert peer.sendtxrcncl_msg_received
        # Reconciliation needs WTXIDRELAY too
        with self.nodes[0].assert_debug_log(["reconciliation was not negotiated"]):
            self.nodes[0].add_outbound_p2p_connection(
                P2PInterface(wtxidrelay=False, support_txrcncl=True), wait_for_verack=False, wait_for_disconnect=True,
                p2p_idx=1, connection_type="outbound-recon")

        self.log.info('SENDTXRCNCL should not be sent if outbound-full-relay')
        peer = self.nodes[0].add_outbound_p2p_connection(
            SendTxrcnclReceiver(), wait_for_verack=True, p2p_idx=0, connection_type="outbound-full-relay")
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info('SENDTXRCNCL should not be sent if block-relay-only')
        peer = self.nodes[0].add_outbound_p2p_connection(
            SendTxrcnclReceiver(), wait_for_verack=True, p2p_idx=0, connection_type="block-relay-only")
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info("SENDTXRCNCL should not be sent if feeler")
        peer = self.nodes[0].add_outbound_p2p_connection(P2PFeelerReceiver(), p2p_idx=0, connection_type="feeler")
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info("SENDTXRCNCL should not be sent if manual")
        peer = self.nodes[0].add_outbound_p2p_connection(
            SendTxrcnclReceiver(), wait_for_verack=True, p2p_idx=0, connection_type="manual")
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info("SENDTXRCNCL should not be sent if addrfetch")
        peer = self.nodes[0].add_outbound_p2p_connection(
            SendTxrcnclReceiver(), wait_for_verack=True, p2p_idx=0, connection_type="addr-fetch")
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info('SENDTXRCNCL not sent if -txreconciliation flag is not set')
        self.restart_node(0, [])
        peer = self.nodes[0].add_p2p_connection(SendTxrcnclReceiver(), send_version=True, wait_for_verack=True)
        assert not peer.sendtxrcncl_msg_received
        self.nodes[0].disconnect_p2ps()

        self.log.info('-txreconciliation cannot be combined with -blocksonly')
        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(
            ['-txreconciliation', '-blocksonly'], 'Error: Cannot set -txreconciliation together with -blocksonly')

        # Check everything concerning *receiving* SENDTXRCNCL
        # First, receiving from *inbound*.
        self.restart_node(0, ["-txreconciliation"])
        self.log.info('valid SENDTXRCNCL received')
        peer = self.nodes[0].add_p2p_connection(PeerNoVerack(), send_version=True, wait_for_verack=False)
        with self.nodes[0].assert_debug_log(["received: sendtxrcncl"], timeout=2):
            peer.send_without_ping(create_sendtxrcncl_msg())
        self.log.info('second SENDTXRCNCL triggers a disconnect')
        with self.nodes[0].assert_debug_log(["(sendtxrcncl received from already registered peer), disconnecting peer=0"]):
            peer.send_without_ping(create_sendtxrcncl_msg())
            peer.wait_for_disconnect()

        self.restart_node(0, [])
        self.log.info('SENDTXRCNCL if no txreconciliation supported is ignored')
        peer = self.nodes[0].add_p2p_connection(PeerNoVerack(), send_version=True, wait_for_verack=False)
        with self.nodes[0].assert_debug_log(['ignored, as our node does not have txreconciliation enabled'], timeout=2):
            peer.send_without_ping(create_sendtxrcncl_msg())
        self.nodes[0].disconnect_p2ps()

        self.restart_node(0, ["-txreconciliation"])

        self.log.info('SENDTXRCNCL with version=0 triggers a disconnect')
        sendtxrcncl_low_version = create_sendtxrcncl_msg()
        sendtxrcncl_low_version.version = 0
        peer = self.nodes[0].add_p2p_connection(PeerNoVerack(), send_version=True, wait_for_verack=False)
        with self.nodes[0].assert_debug_log(["txreconciliation protocol violation"]):
            peer.send_without_ping(sendtxrcncl_low_version)
            peer.wait_for_disconnect()

        self.log.info('SENDTXRCNCL with version=2 is valid')
        sendtxrcncl_higher_version = create_sendtxrcncl_msg()
        sendtxrcncl_higher_version.version = 2
        peer = self.nodes[0].add_p2p_connection(PeerNoVerack(), send_version=True, wait_for_verack=False)
        with self.nodes[0].assert_debug_log(['Register peer=1'], timeout=2):
            peer.send_without_ping(sendtxrcncl_higher_version)
        self.nodes[0].disconnect_p2ps()

        self.log.info('unexpected SENDTXRCNCL is ignored')
        peer = self.nodes[0].add_p2p_connection(PeerNoVerack(), send_version=False, wait_for_verack=False)
        old_version_msg = msg_version()
        old_version_msg.nVersion = 70015
        old_version_msg.strSubVer = P2P_SUBVERSION
        old_version_msg.nServices = P2P_SERVICES
        old_version_msg.relay = 1
        peer.send_without_ping(old_version_msg)
        with self.nodes[0].assert_debug_log(['Ignore unexpected txreconciliation signal'], timeout=2):
            peer.send_without_ping(create_sendtxrcncl_msg())
        self.nodes[0].disconnect_p2ps()

        self.log.info('sending SENDTXRCNCL after sending VERACK triggers a disconnect')
        peer = self.nodes[0].add_p2p_connection(P2PInterface())
        with self.nodes[0].assert_debug_log(["sendtxrcncl received after verack"]):
            peer.send_without_ping(create_sendtxrcncl_msg())
            peer.wait_for_disconnect()

        self.log.info('SENDTXRCNCL without WTXIDRELAY is ignored (recon state is erased after VERACK)')
        peer = self.nodes[0].add_p2p_connection(PeerNoVerack(wtxidrelay=False), send_version=True, wait_for_verack=False)
        with self.nodes[0].assert_debug_log(['Forget txreconciliation state of peer']):
            peer.send_without_ping(create_sendtxrcncl_msg())
            peer.send_and_ping(msg_verack())
        self.nodes[0].disconnect_p2ps()

        # Now, *receiving* from *outbound*.
        self.log.info('SENDTXRCNCL if block-relay-only triggers a disconnect')
        peer = self.nodes[0].add_outbound_p2p_connection(
            PeerNoVerack(), wait_for_verack=False, p2p_idx=0, connection_type="block-relay-only")
        with self.nodes[0].assert_debug_log(["we indicated no tx relay, disconnecting peer=5"]):
            peer.send_without_ping(create_sendtxrcncl_msg())
            peer.wait_for_disconnect()


if __name__ == '__main__':
    SendTxRcnclTest(__file__).main()
