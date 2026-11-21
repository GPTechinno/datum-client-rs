//! Mines blocks on a regtest node with DATUM coinbases: takes a template, builds the coinbase
//! with payout outputs, the merkle path, finds a nonce, submits the block and checks the node's
//! tip moved to it. Once with the extranonce in the scriptsig, once (long tag) in an output.
//!
//! ```text
//! cargo run --example regtest -- 127.0.0.1:18443 user password
//! ```

use std::io::{Read as _, Write as _};
use std::net::TcpStream;

use bitcoin_hashes::{HashEngine, sha256d};
use datum_client::message::Output;
use datum_client::work::{
    Coinbase, CoinbaseSpec, Variant, merkle_branches, merkle_root, target_byte,
};
use embedded_bitcoin_rpc::template::Full;
use embedded_bitcoin_rpc::{Node, TemplateSink, TxInfo};
use embedded_io_async::{ErrorKind, Read, Write};

struct Stream(TcpStream);
impl embedded_io_async::ErrorType for Stream {
    type Error = ErrorKind;
}
impl Read for Stream {
    async fn read(&mut self, b: &mut [u8]) -> Result<usize, ErrorKind> {
        self.0.read(b).map_err(|_| ErrorKind::Other)
    }
}
impl Write for Stream {
    async fn write(&mut self, b: &[u8]) -> Result<usize, ErrorKind> {
        self.0.write(b).map_err(|_| ErrorKind::Other)
    }
    async fn flush(&mut self) -> Result<(), ErrorKind> {
        self.0.flush().map_err(|_| ErrorKind::Other)
    }
}

#[derive(Default)]
struct Txs(Vec<(Vec<u8>, TxInfo)>);

impl TemplateSink for Txs {
    fn start(&mut self, _: usize) -> Result<(), Full> {
        self.0.push((Vec::new(), TxInfo::default()));
        Ok(())
    }
    fn data(&mut self, bytes: &[u8]) -> Result<(), Full> {
        self.0.last_mut().unwrap().0.extend_from_slice(bytes);
        Ok(())
    }
    fn end(&mut self, tx: &TxInfo) -> Result<(), Full> {
        self.0.last_mut().unwrap().1 = *tx;
        Ok(())
    }
}

fn varint(n: usize) -> Vec<u8> {
    match n {
        0..0xfd => vec![n as u8],
        _ => [&[0xfd][..], &(n as u16).to_le_bytes()].concat(),
    }
}

fn sha256d(data: &[u8]) -> [u8; 32] {
    let mut e = sha256d::Hash::engine();
    e.input(data);
    sha256d::Hash::from_engine(e).to_byte_array()
}

/// The hash meets the compact target `bits`.
fn meets(hash: &[u8; 32], bits: u32) -> bool {
    let exp = (bits >> 24) as usize;
    let mut target = [0u8; 32];
    let mantissa = (bits & 0x7f_ffff).to_be_bytes();
    for (k, &b) in mantissa[1..].iter().enumerate() {
        target[32 - exp + k] = b;
    }
    let mut h = *hash;
    h.reverse();
    h <= target
}

fn main() {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "127.0.0.1:18443".into());
    let user = args.next().unwrap_or_else(|| "user".into());
    let pass = args.next().unwrap_or_else(|| "pass".into());
    let mut node = Node::new(&host, &user, &pass).expect("credentials");
    // one connection for every call
    let mut io = Stream(TcpStream::connect(&host).expect("connect"));
    let payouts: Vec<[u8; 22]> = (0..5u8)
        .map(|i| {
            [&[0x00, 0x14][..], &[i + 1; 20]]
                .concat()
                .try_into()
                .unwrap()
        })
        .collect();
    let long_tag = [b'x'; 70];
    embassy_futures::block_on(async {
        for tag in [&b"datum-client-rs"[..], &long_tag] {
            let tip = node.best_block_hash(&mut io).await.expect("best block");
            let mut txs = Txs::default();
            let t = node
                .block_template(&mut io, &mut txs)
                .await
                .unwrap_or_else(|e| panic!("{e:?}: {}", node.error_message()));
            assert_eq!(t.prev_hash, tip);
            println!(
                "template {}: {} transactions, {} bytes, {} weight, value {}",
                t.height, t.txn_count, t.txn_size, t.txn_weight, t.coinbase_value
            );
            let spec = CoinbaseSpec {
                height: t.height,
                value: t.coinbase_value,
                pool_tag: b"< regtest pool >",
                miner_tag: tag,
                unique_id: 4242,
                prime_id: 0x1234_5678,
                extranonce_prefix: 0xb10c,
                pool_script: &[
                    0x00, 0x14, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                ],
                witness_commitment: &t.witness_commitment,
                txn_size: t.txn_size,
                txn_weight: t.txn_weight,
                size_limit: t.size_limit,
                weight_limit: t.weight_limit,
            };
            let outputs = payouts.iter().map(|s| Output {
                value: 10_000_000,
                script: s,
            });
            let mut buf = [0u8; Coinbase::MAX_LEN];
            let cb =
                Coinbase::build(&spec, Variant::Respectable, outputs, &mut buf).expect("coinbase");
            let extranonce = [0x5a; 12];
            let tb = target_byte(131_072);
            let mut txids: Vec<[u8; 32]> = txs.0.iter().map(|(_, i)| i.txid).collect();
            let branches = merkle_branches(&mut txids).expect("branches");
            let root = merkle_root(cb.txid(&buf, &extranonce, tb), &branches);
            let mut header = [0u8; 80];
            header[..4].copy_from_slice(&t.version.to_le_bytes());
            header[4..36].copy_from_slice(&t.prev_hash);
            header[36..68].copy_from_slice(&root);
            header[68..72].copy_from_slice(&t.cur_time.to_le_bytes());
            header[72..76].copy_from_slice(&t.bits.to_le_bytes());
            let hash = (0u32..)
                .find_map(|nonce| {
                    header[76..].copy_from_slice(&nonce.to_le_bytes());
                    let h = sha256d(&header);
                    meets(&h, t.bits).then_some(h)
                })
                .unwrap();
            let coinbase = cb.pieces(&buf, &extranonce, &tb).concat();
            println!(
                "coinbase {} bytes, extranonce {}",
                coinbase.len(),
                if tag.len() > 20 {
                    "in an output"
                } else {
                    "in the scriptsig"
                }
            );
            let count = varint(txs.0.len() + 1);
            let parts = [&header[..], &count, &coinbase]
                .into_iter()
                .chain(txs.0.iter().map(|(d, _)| d.as_slice()));
            let reject = node
                .submit_block(&mut io, parts)
                .await
                .unwrap_or_else(|e| panic!("{e:?}: {}", node.error_message()));
            assert_eq!(reject, None, "block rejected");
            let tip = node.best_block_hash(&mut io).await.expect("best block");
            assert_eq!(tip, hash, "the tip is our block");
            let mut shown = hash;
            shown.reverse();
            println!(
                "block {} accepted: {}",
                t.height,
                shown.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        }
    });
}
