//! Work for DATUM: the coinbase of a job as the pool expects it, its merkle path, and the
//! proofs of work built from the chips' results.
//!
//! The coinbase's scriptsig holds the block height (BIP 34), the pool's and the miner's tags,
//! then an identifier: `0x07`, the share difficulty exponent (written in each share, `0xFF` in
//! the coinbase sent to the pool), the gateway's unique id (2 bytes) and the pool's prime id (4
//! bytes). The extranonce (a 2-byte prefix, then extranonce1 and extranonce2: 14 bytes) follows
//! in the scriptsig when it fits, else in an `OP_RETURN` output. Then come the pool's payout
//! outputs (the coinbaser), the pool's own output for the rest, and the witness commitment.

use bitcoin_hashes::{HashEngine, sha256d};
use heapless::Vec;

use crate::message::{EXTRANONCE_LEN, Output, Writer};

/// The start of every coinbase: version 1, one input spending nothing.
const COINBASE_START: [u8; 41] = {
    let mut s = [0u8; 41];
    s[0] = 1;
    s[4] = 1;
    s[37] = 0xff;
    s[38] = 0xff;
    s[39] = 0xff;
    s[40] = 0xff;
    s
};
/// Most bytes of tags in the scriptsig.
const MAX_TAG_SPACE: usize = 86;
/// The scriptsig takes the extranonce push (15 bytes) up to this length.
const MAX_INPUT_FOR_EXTRANONCE: usize = 85;
/// The script opcodes pushing the numbers 0 and 1 (`OP_2` to `OP_16` follow `OP_1`).
const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
/// The `OP_RETURN` output carrying the extranonce: value 0, a 16-byte script `OP_RETURN PUSH14`.
const EXTRANONCE_OUTPUT: [u8; 11] = [0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x6a, 0x0e];
/// What variant 3 keeps outside the payout outputs, beyond the pool script and the scriptsig.
const FIXED_BYTES: usize = 119;

/// Most transactions' merkle path length.
pub const MAX_BRANCHES: usize = 16;

/// Coinbase variants, by the pool's coinbase id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Variant {
    /// Everything to the pool's script (used when the pool gave no payout split).
    Empty = 0,
    /// The payout split up to a 6.5 KB coinbase.
    Respectable = 3,
}

/// What a coinbase is made of.
#[derive(Clone, Debug)]
pub struct CoinbaseSpec<'a> {
    pub height: u32,
    pub value: u64,
    /// The pool's tag, from its configuration.
    pub pool_tag: &'a [u8],
    /// The miner's tag.
    pub miner_tag: &'a [u8],
    /// The gateway's id among those of the same tags (1 to 65535).
    pub unique_id: u16,
    pub prime_id: u32,
    /// Per-job prefix of the extranonce.
    pub extranonce_prefix: u16,
    /// The pool's output script, from its configuration.
    pub pool_script: &'a [u8],
    /// The template's witness commitment script.
    pub witness_commitment: &'a [u8],
    /// The template, for the room left in the block: its transactions' size and weight, and
    /// the block's limits.
    pub txn_size: u32,
    pub txn_weight: u32,
    pub size_limit: u32,
    pub weight_limit: u32,
}

/// A coinbase around its extranonce, kept in a buffer of the caller: `coinb1` then `coinb2`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Coinbase {
    pub id: u8,
    pub coinb1_len: usize,
    pub coinb2_len: usize,
    /// Where the share difficulty exponent sits in `coinb1`.
    pub target_byte_index: usize,
}

fn varint(w: &mut Writer, n: u64) -> Option<()> {
    match n {
        0..0xfd => w.u8(n as u8),
        0xfd..=0xffff => {
            w.u8(0xfd)?;
            w.u16(n as u16)
        }
        0x1_0000..=0xffff_ffff => {
            w.u8(0xfe)?;
            w.u32(n as u32)
        }
        _ => {
            w.u8(0xff)?;
            w.u64(n)
        }
    }
}

fn output(w: &mut Writer, value: u64, script: &[u8]) -> Option<()> {
    w.u64(value)?;
    varint(w, script.len() as u64)?;
    w.bytes(script)
}

/// The scriptsig before the extranonce, and where its difficulty exponent is.
pub fn coinbase_input(spec: &CoinbaseSpec) -> Option<(Vec<u8, 128>, usize)> {
    let mut s: Vec<u8, 128> = Vec::new();
    // BIP 34 height, minimally encoded as the rule checks it: 0 as `OP_0`, 1 to 16 as `OP_1` to
    // `OP_16`, larger ones as a push of their little-endian bytes, with a sign byte if needed
    match spec.height {
        0 => s.push(OP_0).ok()?,
        h @ 1..=16 => s.push(OP_1 - 1 + h as u8).ok()?,
        h => {
            let mut h = u64::from(h);
            let mut bytes: Vec<u8, 9> = Vec::new();
            loop {
                bytes.push(h as u8).ok()?;
                h >>= 8;
                if h == 0 {
                    break;
                }
            }
            if bytes.last().is_some_and(|&b| b >= 0x80) {
                bytes.push(0).ok()?;
            }
            s.push(bytes.len() as u8).ok()?;
            s.extend_from_slice(&bytes).ok()?;
        }
    }
    // tags: pool tag, 0x0F, miner tag, 0x00
    let primary = &spec.pool_tag[..spec.pool_tag.len().min(MAX_TAG_SPACE - 1)];
    let room = MAX_TAG_SPACE - primary.len() - 1;
    let secondary = &spec.miner_tag[..spec.miner_tag.len().min(room.saturating_sub(1))];
    let k = match (primary.is_empty(), secondary.is_empty()) {
        (_, false) => primary.len() + secondary.len() + 2,
        (false, true) => primary.len() + 1,
        (true, true) => 0,
    };
    if k == 0 {
        s.extend_from_slice(&[0x01, 0x00]).ok()?;
    } else {
        if k > 75 {
            s.push(0x4c).ok()?;
        }
        s.push(k as u8).ok()?;
        s.extend_from_slice(primary).ok()?;
        if !secondary.is_empty() {
            s.push(0x0f).ok()?;
            s.extend_from_slice(secondary).ok()?;
        }
        s.push(0x00).ok()?;
    }
    // the identifier
    s.push(0x07).ok()?;
    let target_index = s.len();
    s.push(0xff).ok()?;
    s.extend_from_slice(&spec.unique_id.to_le_bytes()).ok()?;
    s.extend_from_slice(&spec.prime_id.to_le_bytes()).ok()?;
    Some((s, target_index))
}

/// Room for the payout outputs in a coinbase of at most `max` bytes, `fixed` of them taken by
/// the rest, within the block's size and weight limits.
fn room(spec: &CoinbaseSpec, max: i64, fixed: i64) -> i64 {
    let total = fixed + max;
    let mut room = total;
    let size = i64::from(spec.txn_size) + 85 + 36;
    if total + size > i64::from(spec.size_limit) {
        room = i64::from(spec.size_limit) - size - fixed;
        if room < 0 {
            return 0;
        }
    }
    let weight = i64::from(spec.txn_weight) + 340 + 36;
    if (total << 2) + weight > i64::from(spec.weight_limit) {
        room = ((i64::from(spec.weight_limit) - weight) >> 2) - fixed;
        if room < 0 {
            return 0;
        }
    }
    room.max(0).min(max - fixed)
}

impl Coinbase {
    /// Most bytes a coinbase of these variants takes.
    pub const MAX_LEN: usize = 7424;

    /// Builds the coinbase `variant` from `spec` and the pool's payout `outputs` into `buf`
    /// ([`Coinbase::MAX_LEN`] bytes are always enough).
    pub fn build<'o>(
        spec: &CoinbaseSpec,
        variant: Variant,
        outputs: impl Iterator<Item = Output<'o>> + Clone,
        buf: &mut [u8],
    ) -> Option<Self> {
        let (input, target_in_input) = coinbase_input(spec)?;
        let in_scriptsig = input.len() <= MAX_INPUT_FOR_EXTRANONCE;
        let mut w = Writer::new(buf);
        w.bytes(&COINBASE_START)?;
        let input_len = if in_scriptsig {
            input.len() + 15
        } else {
            input.len()
        };
        varint(&mut w, input_len as u64)?;
        let target_byte_index = w.len() + target_in_input;
        w.bytes(&input)?;
        let prefix = spec.extranonce_prefix.to_be_bytes();
        if in_scriptsig {
            w.u8(0x0e)?;
            w.bytes(&prefix)?;
        } else {
            w.bytes(&[0xff; 4])?;
        }
        // the payout outputs that fit, chosen twice the same way: counted, then written
        let extra = if in_scriptsig { 0 } else { 10 };
        let fixed = (FIXED_BYTES + spec.pool_script.len() + input.len() + extra) as i64;
        let fitting = || {
            let mut left = room(spec, 6500, fixed);
            let mut paid = 0u64;
            let mut done = variant != Variant::Respectable;
            outputs.clone().filter(move |o| {
                let cost = (o.script.len() + 9) as i64;
                if done || cost > left || paid + o.value > spec.value {
                    return false;
                }
                left -= cost;
                paid += o.value;
                done = left < 30 || paid >= spec.value;
                true
            })
        };
        let picked = fitting().count();
        // outputs: [extranonce], payouts, pool, witness commitment
        let count = picked as u64 + 2;
        let coinb1_len;
        if in_scriptsig {
            coinb1_len = w.len();
            w.bytes(&[0xff; 4])?;
            varint(&mut w, count)?;
        } else {
            varint(&mut w, count + 1)?;
            w.bytes(&EXTRANONCE_OUTPUT)?;
            w.bytes(&prefix)?;
            coinb1_len = w.len();
        }
        let mut paid = 0u64;
        for o in fitting() {
            paid += o.value;
            output(&mut w, o.value, o.script)?;
        }
        if spec.value > paid {
            output(&mut w, spec.value - paid, spec.pool_script)?;
        } else {
            // every sat went to the payouts: an empty OP_RETURN keeps the output count
            output(&mut w, 0, &[0x6a, 0x01, 0x00])?;
        }
        output(&mut w, 0, spec.witness_commitment)?;
        w.u32(0)?;
        Some(Coinbase {
            id: variant as u8,
            coinb1_len,
            coinb2_len: w.len() - coinb1_len,
            target_byte_index,
        })
    }

    /// `coinb1` in the coinbase's buffer, with `0xFF` for the share difficulty exponent.
    pub fn coinb1<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[..self.coinb1_len]
    }

    pub fn coinb2<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.coinb1_len..self.coinb1_len + self.coinb2_len]
    }

    /// The serialized coinbase with `extranonce` and the share difficulty exponent
    /// `target_byte`, in pieces.
    pub fn pieces<'a>(
        &self,
        buf: &'a [u8],
        extranonce: &'a [u8; EXTRANONCE_LEN],
        target_byte: &'a u8,
    ) -> [&'a [u8]; 5] {
        let c1 = self.coinb1(buf);
        let t = self.target_byte_index;
        [
            &c1[..t],
            core::slice::from_ref(target_byte),
            &c1[t + 1..],
            extranonce,
            self.coinb2(buf),
        ]
    }

    /// The txid of the coinbase with `extranonce` and `target_byte`, internal byte order.
    pub fn txid(&self, buf: &[u8], extranonce: &[u8; EXTRANONCE_LEN], target_byte: u8) -> [u8; 32] {
        let mut e = sha256d::Hash::engine();
        for piece in self.pieces(buf, extranonce, &target_byte) {
            e.input(piece);
        }
        sha256d::Hash::from_engine(e).to_byte_array()
    }
}

/// The merkle path of the coinbase in a block of the transactions `txids` (internal byte
/// order, the coinbase excluded), computed in place.
pub fn merkle_branches(txids: &mut [[u8; 32]]) -> Option<Vec<[u8; 32], MAX_BRANCHES>> {
    let mut branches = Vec::new();
    let mut n = txids.len();
    while n > 0 {
        branches.push(txids[0]).ok()?;
        let pairs = n / 2;
        for i in 0..pairs {
            let a = txids[1 + 2 * i];
            let b = if 2 + 2 * i < n { txids[2 + 2 * i] } else { a };
            txids[i] = hash_pair(&a, &b);
        }
        n = pairs;
    }
    Some(branches)
}

fn hash_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut e = sha256d::Hash::engine();
    e.input(a);
    e.input(b);
    sha256d::Hash::from_engine(e).to_byte_array()
}

/// The merkle root from the coinbase txid and its path.
pub fn merkle_root(coinbase_txid: [u8; 32], branches: &[[u8; 32]]) -> [u8; 32] {
    branches
        .iter()
        .fold(coinbase_txid, |acc, b| hash_pair(&acc, b))
}

/// The share difficulty exponent of `difficulty`: its floor log2.
pub fn target_byte(difficulty: u64) -> u8 {
    if difficulty == 0 {
        0
    } else {
        63 - difficulty.leading_zeros() as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POOL_SCRIPT: &[u8] = &[
        0xa9, 0x14, 0x41, 0x3b, 0x59, 0x01, 0xfe, 0x4e, 0x59, 0x1c, 0x95, 0x40, 0x5f, 0xd4, 0x46,
        0xb5, 0xb0, 0x02, 0xda, 0x57, 0x5b, 0xf0, 0x87,
    ];
    const WITNESS: &[u8] = &[
        0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    ];

    fn spec<'a>(miner_tag: &'a [u8]) -> CoinbaseSpec<'a> {
        CoinbaseSpec {
            height: 900_000,
            value: 312_600_000,
            pool_tag: b"< OCEAN.XYZ >",
            miner_tag,
            unique_id: 4242,
            prime_id: 0x5f90_ce46,
            extranonce_prefix: 0xb10c,
            pool_script: POOL_SCRIPT,
            witness_commitment: WITNESS,
            txn_size: 1_000_000,
            txn_weight: 3_000_000,
            size_limit: 4_000_000,
            weight_limit: 4_000_000,
        }
    }

    /// A parsed transaction: scriptsig, outputs (value, script), lock time.
    struct Tx {
        scriptsig: std::vec::Vec<u8>,
        outputs: std::vec::Vec<(u64, std::vec::Vec<u8>)>,
    }

    fn parse(tx: &[u8]) -> Tx {
        let mut r = crate::message::Reader(tx);
        let varint = |r: &mut crate::message::Reader| -> u64 {
            match r.u8().unwrap() {
                0xfd => u16::from_le_bytes(r.take(2).unwrap().try_into().unwrap()).into(),
                0xfe => r.u32().unwrap().into(),
                0xff => r.u64().unwrap(),
                n => n.into(),
            }
        };
        assert_eq!(r.u32(), Some(1));
        assert_eq!(varint(&mut r), 1);
        assert_eq!(
            r.take(36).unwrap(),
            &[[0u8; 32].as_slice(), &[0xff; 4]].concat()[..]
        );
        let n = varint(&mut r) as usize;
        let scriptsig = r.take(n).unwrap().to_vec();
        assert_eq!(r.take(4).unwrap(), &[0xff; 4]);
        let outs = varint(&mut r);
        let outputs = (0..outs)
            .map(|_| {
                let v = r.u64().unwrap();
                let n = varint(&mut r) as usize;
                (v, r.take(n).unwrap().to_vec())
            })
            .collect();
        assert_eq!(r.take(4).unwrap(), &[0; 4]);
        assert!(r.0.is_empty(), "nothing after the lock time");
        Tx { scriptsig, outputs }
    }

    fn full(cb: &Coinbase, buf: &[u8], target_byte: u8) -> std::vec::Vec<u8> {
        cb.pieces(buf, &[0xee; EXTRANONCE_LEN], &target_byte)
            .concat()
    }

    #[test]
    fn the_scriptsig() {
        let (s, t) = coinbase_input(&spec(b"Bitaxe")).unwrap();
        let mut expected = std::vec![3, 0xa0, 0xbb, 0x0d, 13 + 6 + 2];
        expected.extend_from_slice(b"< OCEAN.XYZ >");
        expected.push(0x0f);
        expected.extend_from_slice(b"Bitaxe");
        expected.push(0);
        expected.extend_from_slice(&[0x07, 0xff, 0x92, 0x10, 0x46, 0xce, 0x90, 0x5f]);
        assert_eq!(s.as_slice(), &expected[..]);
        assert_eq!(s[t], 0xff);
        // a height whose top byte has its sign bit set takes a zero byte
        let mut sp = spec(b"");
        sp.height = 0x80;
        assert_eq!(&coinbase_input(&sp).unwrap().0[..3], &[2, 0x80, 0]);
        sp.pool_tag = b"";
        assert_eq!(&coinbase_input(&sp).unwrap().0[3..5], &[0x01, 0x00]);
        // the heights an opcode pushes
        for (height, first) in [
            (0, &[0x00][..]),
            (1, &[0x51]),
            (16, &[0x60]),
            (17, &[1, 17]),
        ] {
            sp.height = height;
            assert_eq!(
                &coinbase_input(&sp).unwrap().0[..first.len()],
                first,
                "{height}"
            );
        }
    }

    #[test]
    fn an_empty_coinbase_pays_the_pool() {
        let mut buf = [0u8; Coinbase::MAX_LEN];
        let cb = Coinbase::build(
            &spec(b"Bitaxe"),
            Variant::Empty,
            core::iter::empty(),
            &mut buf,
        )
        .unwrap();
        assert_eq!(cb.id, 0);
        assert_eq!(cb.coinb1(&buf)[cb.target_byte_index], 0xff);
        let tx = parse(&full(&cb, &buf, 17));
        // the scriptsig holds the extranonce push: 0x0E, the prefix, 12 bytes
        let n = tx.scriptsig.len();
        assert_eq!(&tx.scriptsig[n - 15..n - 12], &[0x0e, 0xb1, 0x0c]);
        assert_eq!(&tx.scriptsig[n - 12..], &[0xee; 12]);
        assert_eq!(
            tx.outputs,
            [(312_600_000, POOL_SCRIPT.to_vec()), (0, WITNESS.to_vec())]
        );
        assert_eq!(full(&cb, &buf, 17)[cb.target_byte_index], 17);
    }

    #[test]
    fn a_respectable_coinbase_carries_the_payouts_that_fit() {
        let scripts: std::vec::Vec<[u8; 22]> = (0..1000u32)
            .map(|i| {
                let mut s = [0u8; 22];
                s[1] = 0x14;
                s[2..6].copy_from_slice(&i.to_le_bytes());
                s
            })
            .collect();
        let outputs = scripts.iter().map(|s| Output {
            value: 100_000,
            script: s,
        });
        let mut buf = [0u8; Coinbase::MAX_LEN];
        let cb =
            Coinbase::build(&spec(b"Bitaxe"), Variant::Respectable, outputs, &mut buf).unwrap();
        let tx_bytes = full(&cb, &buf, 17);
        assert!(tx_bytes.len() <= 6500 + 30, "{} bytes", tx_bytes.len());
        let tx = parse(&tx_bytes);
        let payouts = tx.outputs.len() - 2;
        assert!(payouts > 150, "{payouts} payouts");
        assert_eq!(tx.outputs[0], (100_000, scripts[0].to_vec()));
        let total: u64 = tx.outputs.iter().map(|o| o.0).sum();
        assert_eq!(total, 312_600_000);
        assert_eq!(tx.outputs[payouts].1, POOL_SCRIPT);
        assert_eq!(tx.outputs[payouts + 1], (0, WITNESS.to_vec()));
    }

    #[test]
    fn a_long_scriptsig_moves_the_extranonce_to_an_output() {
        let tag = [b'x'; 70];
        let mut buf = [0u8; Coinbase::MAX_LEN];
        let cb =
            Coinbase::build(&spec(&tag), Variant::Empty, core::iter::empty(), &mut buf).unwrap();
        let tx = parse(&full(&cb, &buf, 17));
        assert_eq!(tx.outputs.len(), 3);
        let mut extranonce = std::vec![0x6a, 0x0e, 0xb1, 0x0c];
        extranonce.extend_from_slice(&[0xee; 12]);
        assert_eq!(tx.outputs[0], (0, extranonce));
    }

    #[test]
    fn merkle_branches_and_root() {
        let t: std::vec::Vec<[u8; 32]> = (1..=5u8).map(|i| [i; 32]).collect();
        let cb = [0u8; 32];
        // the root of [cb, t1..t5] computed level by level
        let mut level: std::vec::Vec<[u8; 32]> =
            core::iter::once(cb).chain(t.iter().copied()).collect();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().unwrap());
            }
            level = level.chunks(2).map(|p| hash_pair(&p[0], &p[1])).collect();
        }
        let mut scratch = t.clone();
        let branches = merkle_branches(&mut scratch).unwrap();
        assert_eq!(branches.len(), 3);
        assert_eq!(branches[0], t[0]);
        assert_eq!(merkle_root(cb, &branches), level[0]);
        assert!(merkle_branches(&mut []).unwrap().is_empty());
        assert_eq!(merkle_root(cb, &[]), cb);
    }

    #[test]
    fn target_bytes() {
        assert_eq!(target_byte(131_072), 17);
        assert_eq!(target_byte(131_071), 16);
        assert_eq!(target_byte(1), 0);
        assert_eq!(target_byte(0), 0);
    }
}
