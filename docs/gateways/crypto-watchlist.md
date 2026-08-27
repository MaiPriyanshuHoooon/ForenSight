# Gateway Review — Crypto Address Watchlist

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** part of `analyzers.keywordhash`; loader `CryptoWatchlist`
> **Status:** ✅ APPROVED by user 2026-08-27.

## 0. Scope

Detecting a wallet address establishes that a wallet exists. Whether it is an address anyone is
looking for is a different question, and only a list answers it. OFAC publishes its SDN
cryptocurrency address list as a plain file, so this works with **zero network connectivity** —
the offline-first pillar is preserved.

## 1. Reuse decision — detection is NOT reimplemented

`PiiEngine` already finds Bitcoin (Base58Check and bech32) and Ethereum (EIP-55) addresses with real
checksum validation across every fact field. This adds only the lookup and a chain label on top of
hits it already produces. Collectors that publish addresses explicitly (`address`,
`eth_addresses`, `sol_addresses`) are additionally checked directly — PiiEngine detects only BTC and
ETH shapes, so a Solana or Tron address on a sanctions list would otherwise appear in the report
while silently skipping the check.

## 2. Decisions

1. **Sidecar-loaded, same plumbing as keyword lists and hashsets** — `<sidecar>/crypto-addresses/`,
   one address per line, `#` comments, optional `,<label>`, optional `<name>.<severity>.txt`. Each
   file's SHA-256 and entry count are footprint-disclosed for reproducibility.
2. **Severity ceiling is High**, for the same reason as posture: the Critical tiers are reserved.
3. **Matching is exact and offline.** No address is submitted anywhere, so a hit implies nothing
   about balance, transaction history, or clustering — stated in the footprint.
4. **When no list is present, the footprint says addresses were detected and chain-labelled but NOT
   CHECKED**, and that zero hits therefore means "not checked", never "checked and clean".
5. **Chain is taken from the collector's own `wallet_format` where it publishes one**, not inferred
   from address shape — inferring reported every Ethereum keystore address as Bitcoin.
