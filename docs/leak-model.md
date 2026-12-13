# Double-extortion leak model

Attackers steal before they encrypt, then sell silence. Leak leverage grows
with reachability (internet > partner > internal), sensitivity (regulated >
confidential > internal > public), record volume, and time (long retention
and stale reviews). It shrinks with encryption at rest, access logging that
makes bulk reads visible, DLP/egress monitoring that trips on exfiltration,
short retention, and a named owner who actually reviews the asset.

This tool scores a declared inventory only. It never scrapes leak sites,
probes assets, or touches the network: the inventory is yours to declare
honestly, ideally from your CMDB or attack-surface tooling.
