P2P and network changes
-----------------------

- Transaction reconciliation (Erlay, BIP 330) can be enabled with
  `-txreconciliation` (default: off). The node then opens up to 4 additional
  outbound connections on which transactions are reconciled instead of
  announced one by one, and lets a limited number of inbound peers reconcile
  with it. These connections count towards `-maxconnections` and are
  reported as `outbound-recon` by `getpeerinfo` and `recon` by
  `bitcoin-cli -netinfo`. Connections added with `-addnode` or `-connect` do
  not reconcile. Sketch extensions are not supported. The option cannot be
  combined with `-blocksonly`. (#35591)

- Peers that send reconciliation messages (`reqtxrcncl`, `sketch`,
  `reqsketchext`, `reconcildiff`) without having negotiated reconciliation are
  now disconnected instead of ignored. (#35591)
