# datum-client

A `no_std` client of [DATUM](https://ocean.xyz/docs/datum), the protocol between a DATUM
gateway and its pool. A miner using it builds its own block templates and mines them for a
DATUM pool. The pool only splits the coinbase value into payouts and counts the shares.

It runs in constant memory over any `embedded-io-async` stream, without an allocator:

- `crypto`: the protocol's libsodium constructions in Rust. These are Ed25519 signatures,
  X25519 `crypto_box` (XSalsa20-Poly1305) and sealed boxes, plus a two-pass box that encrypts a
  message of megabytes as it is sent.
- `frame`: the 4-byte headers, their rolling XOR keys, and the session nonces.
- `message`: the handshake, the pool's configuration, coinbase splits ("coinbaser"), share
  responses, validation requests, and proofs of work.
- `client`: the async client. It runs the handshake, polls the pool's messages, and sends
  shares and coinbaser requests. It answers validation requests (short ids, chosen
  transactions, the whole block) from any `Template`, streaming them.
- `work`: the gateway's side of the job. That is the coinbase the pool expects (height, tags,
  identifier with the share difficulty byte, extranonce in the scriptsig or in an `OP_RETURN`
  output, payouts within the block's room), merkle paths, and the share difficulty byte.

Features: `defmt` (formatting of the public types, and logs) or `log` (logs).

## Examples

- `probe`: connects to a pool (OCEAN by default), prints its message of the day and
  configuration, and asks it to split a coinbase.
- `pool`: a test pool. It runs the handshake, sends its configuration and splits coinbases. It
  checks every proof of work by rebuilding the coinbase, merkle root and header. It asks to
  validate each job and checks the replies (merkle root, short ids, transactions).
- `regtest`: mines blocks on a regtest Bitcoin node with DATUM coinbases. It needs
  [embedded-bitcoin-rpc](https://github.com/GPTechinno/embedded-bitcoin-rpc).

## Checked against

- libsodium (through PyNaCl): signatures, boxes and sealed boxes, both ways.
- The DATUM Gateway's own functions: the header key schedule and the session nonces.
- OCEAN's pool: handshake, configuration and coinbase split.
- Bitcoin Core 32.1 on regtest: blocks with these coinbases (payouts, witness commitment,
  extranonce in the scriptsig or in an output) are accepted.

## Licence

MIT. The protocol and the coinbase rules come from the
[DATUM Gateway](https://github.com/OCEAN-xyz/datum_gateway) (MIT), whose copyright notice is
kept in `LICENSE`.
