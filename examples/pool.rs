//! A DATUM pool for tests, one client at a time: it runs the handshake, sends its configuration,
//! splits coinbase values into a few payouts, and checks every proof of work: it rebuilds the
//! coinbase, the merkle root and the header, and answers accepted only when the header meets
//! the share target. On a job's first share it asks for the job's whole block, then its short
//! ids, then two of its transactions, and checks each reply against the transactions of the
//! block (their txids against the merkle root of the share).
//!
//! ```text
//! cargo run --example pool -- [listen address] [minimum difficulty] [share target scale] [validate]
//! ```
//! With `validate`, it asks to validate each new job without waiting for a share (the client's
//! jobs being numbered from 0 in the order of the coinbase splits), and checks the replies
//! against each other but not against a merkle root.
//! The scale multiplies the difficulty a share must meet: below 1 for regtest shares.
//! It prints its public key, for the client.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use bitcoin_hashes::{HashEngine, sha256d};
use datum_client::crypto::{self, Keys, MAC_LEN, PublicKeys, SIGNATURE_LEN, SharedKey};
use datum_client::frame::{
    CMD_HANDSHAKE, CMD_HANDSHAKE_RESPONSE, CMD_MINING, Header, HeaderKeys, Nonces, increment,
};
use siphasher::sip::SipHasher24;

const CROSSCHECK: [u8; 32] = [
    0xA3, 0x4F, 0xC1, 0x9C, 0x5E, 0x88, 0x76, 0x12, 0x0A, 0x79, 0x3E, 0xF1, 0x6C, 0x93, 0x54, 0xAF,
    0xB8, 0x1D, 0xE8, 0x5A, 0x20, 0xC7, 0x94, 0x38, 0x6F, 0xA1, 0x02, 0xD9, 0x4A, 0x7B, 0xF0, 0x11,
];
/// The pool's payout script.
const POOL_SCRIPT: [u8; 22] = [
    0x00, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
];

fn sha256d(pieces: &[&[u8]]) -> [u8; 32] {
    let mut e = sha256d::Hash::engine();
    for p in pieces {
        e.input(p);
    }
    sha256d::Hash::from_engine(e).to_byte_array()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Difficulty of a header hash (internal byte order).
fn difficulty(hash: &[u8; 32]) -> f64 {
    let value = hash
        .iter()
        .rev()
        .fold(0f64, |v, &b| v * 256.0 + f64::from(b));
    65535.0 * 2f64.powi(208) / value
}

fn nbits_target_difficulty(nbits: u32) -> f64 {
    let exp = (nbits >> 24) as i32;
    let mantissa = f64::from(nbits & 0x7f_ffff);
    65535.0 * 2f64.powi(208) / (mantissa * 2f64.powi(8 * (exp - 3)))
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.take(2).try_into().unwrap())
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }
    fn varint(&mut self) -> usize {
        match self.u8() {
            0xfd => self.u16().into(),
            0xfe => self.u32() as usize,
            0xff => self.u64() as usize,
            n => n.into(),
        }
    }
}

/// The txid and wtxid of a serialized transaction.
fn tx_ids(tx: &[u8]) -> ([u8; 32], [u8; 32]) {
    let segwit = tx[4] == 0 && tx[5] == 1;
    let mut r = Reader(&tx[if segwit { 6 } else { 4 }..]);
    let start = tx.len() - r.0.len();
    let inputs = r.varint();
    for _ in 0..inputs {
        r.take(36);
        let n = r.varint();
        r.take(n + 4);
    }
    let outputs = r.varint();
    for _ in 0..outputs {
        r.take(8);
        let n = r.varint();
        r.take(n);
    }
    let end = tx.len() - r.0.len();
    if segwit {
        for _ in 0..inputs {
            for _ in 0..r.varint() {
                let n = r.varint();
                r.take(n);
            }
        }
    }
    assert_eq!(r.0.len(), 4, "lock time at the end");
    let txid = sha256d(&[&tx[..4], &tx[start..end], &tx[tx.len() - 4..]]);
    (txid, sha256d(&[tx]))
}

#[derive(Default, Clone)]
struct Job {
    prev_hash: [u8; 32],
    nbits: u32,
    height: u32,
    txn_count: u32,
    txn_size: u32,
    branches: Vec<[u8; 32]>,
    coinbases: HashMap<u8, (Vec<u8>, Vec<u8>)>,
    target_byte_index: usize,
    /// The coinbase txid of the first share, and its merkle root.
    first_share: Option<([u8; 32], [u8; 32])>,
    /// Transactions of the block, from the validation.
    txs: Vec<Vec<u8>>,
    validated: bool,
}

struct Session {
    io: TcpStream,
    headers: HeaderKeys,
    nonces: Nonces,
    shared: SharedKey,
    session: Keys,
    siphash: (u64, u64),
    min_target_byte: u8,
    scale: f64,
    /// Validate each new job at once, and the coinbase splits sent so far.
    validate_jobs: bool,
    coinbasers: u8,
    jobs: HashMap<u8, Job>,
}

impl Session {
    fn send(&mut self, data: &[u8], signed: bool) {
        let mut msg = data.to_vec();
        if signed {
            let sig = self.session.sign(&msg);
            msg.extend_from_slice(&sig);
        }
        let mac = self.shared.seal_in_place(&self.nonces.send, &mut msg);
        increment(&mut self.nonces.send);
        let h = self.headers.encode(Header {
            len: (msg.len() + MAC_LEN) as u32,
            signed,
            encrypted: true,
            command: CMD_MINING,
            ..Default::default()
        });
        self.io.write_all(&h).unwrap();
        self.io.write_all(&mac).unwrap();
        self.io.write_all(&msg).unwrap();
    }

    fn receive(&mut self) -> Option<Vec<u8>> {
        let mut h = [0u8; 4];
        self.io.read_exact(&mut h).ok()?;
        let h = self.headers.decode(h);
        let mut data = vec![0u8; h.len as usize];
        self.io.read_exact(&mut data).ok()?;
        assert!(h.encrypted && h.command == CMD_MINING, "{h:?}");
        let n = self
            .shared
            .open(&self.nonces.receive, &mut data)
            .expect("decrypts");
        increment(&mut self.nonces.receive);
        Some(data[MAC_LEN..MAC_LEN + n].to_vec())
    }

    fn short_id(&self, wtxid: &[u8; 32]) -> u64 {
        use std::hash::Hasher;
        let mut h = SipHasher24::new_with_keys(self.siphash.0, self.siphash.1);
        h.write(wtxid);
        h.finish()
    }

    fn coinbaser(&mut self, m: &[u8]) {
        let mut r = Reader(&m[1..]);
        let value = r.u64();
        let prev = r.take(32);
        println!("coinbaser request: {value} sats on {}", hex(prev));
        // three payouts of 1 % each
        let mut body = vec![7u8];
        for i in 1..=3u8 {
            body.extend_from_slice(&(value / 100).to_le_bytes());
            body.push(22);
            body.extend_from_slice(&[0x00, 0x14]);
            body.extend_from_slice(&[i; 20]);
        }
        let mut reply = vec![0x11];
        reply.extend_from_slice(&value.to_le_bytes());
        reply.extend_from_slice(&(body.len() as u32).to_le_bytes());
        reply.extend_from_slice(&body);
        self.send(&reply, false);
        if self.validate_jobs {
            let job = self.coinbasers % 8;
            self.coinbasers += 1;
            self.jobs.insert(job, Job::default());
            self.send(&[0x50, 0x12, job], false);
        }
    }

    fn pow(&mut self, m: &[u8]) {
        let mut r = Reader(&m[1..]);
        let (job_id, coinbase_id, flags, target_byte) = (r.u8(), r.u8(), r.u8(), r.u8());
        let (ntime, nonce, version) = (r.u32(), r.u32(), r.u32());
        assert_eq!(r.u8(), 12, "extranonce length");
        let extranonce: [u8; 12] = r.take(12).try_into().unwrap();
        let end = r.0.iter().position(|&b| b == 0).unwrap();
        let user = String::from_utf8_lossy(r.take(end)).into_owned();
        r.take(1 + 4);
        let job = self.jobs.entry(job_id).or_default();
        if r.0[0] == 0x01 {
            r.take(1);
            job.prev_hash = r.take(32).try_into().unwrap();
            job.target_byte_index = r.u16().into();
            job.nbits = r.u32();
            let _coinbaser = r.u8();
            job.height = r.u32();
            let _value = r.u64();
            job.txn_count = r.u32();
            let _weight = r.u32();
            job.txn_size = r.u32();
            let _sigops = r.u32();
            let n = r.u8();
            job.branches = (0..n).map(|_| r.take(32).try_into().unwrap()).collect();
            job.coinbases.clear();
            job.first_share = None;
            job.validated = false;
        }
        if r.0[0] == 0x02 {
            r.take(1);
            let id = r.u8();
            let (l1, l2) = (r.u16() as usize, r.u16() as usize);
            let c1 = r.take(l1).to_vec();
            let c2 = r.take(l2).to_vec();
            assert_eq!(c1[job.target_byte_index], 0xff, "target byte placeholder");
            job.coinbases.insert(id, (c1, c2));
        }
        assert_eq!(r.u8(), 0xfe, "end of the POW");
        let (c1, c2) = job
            .coinbases
            .get(&coinbase_id)
            .expect("the coinbase was sent");
        let mut c1 = c1.clone();
        c1[job.target_byte_index] = target_byte;
        let cb_txid = sha256d(&[&c1, &extranonce, c2]);
        let root = job
            .branches
            .iter()
            .fold(cb_txid, |acc, b| sha256d(&[&acc, b]));
        let mut header = Vec::with_capacity(80);
        header.extend_from_slice(&version.to_le_bytes());
        header.extend_from_slice(&job.prev_hash);
        header.extend_from_slice(&root);
        header.extend_from_slice(&ntime.to_le_bytes());
        header.extend_from_slice(&job.nbits.to_le_bytes());
        header.extend_from_slice(&nonce.to_le_bytes());
        let hash = sha256d(&[&header]);
        let d = difficulty(&hash);
        let block = d >= nbits_target_difficulty(job.nbits);
        let ok =
            target_byte >= self.min_target_byte && d >= 2f64.powi(target_byte.into()) * self.scale;
        println!(
            "share job {job_id} coinbase {coinbase_id} height {} from {user}: difficulty {d:.0} for 2^{target_byte}{}{} -> {}",
            job.height,
            if flags & 1 != 0 { ", block" } else { "" },
            if block {
                " (meets the network target)"
            } else {
                ""
            },
            if ok { "accepted" } else { "REJECTED" }
        );
        assert_eq!(flags & 1 != 0, block, "the block flag");
        let first = job.first_share.is_none();
        if first {
            job.first_share = Some((cb_txid, root));
        }
        let mut reply = vec![
            0x8f,
            if ok { 0x50 } else { 0x66 },
            if ok { 0 } else { 10 },
            0,
        ];
        reply.extend_from_slice(&nonce.to_le_bytes());
        reply.push(target_byte);
        reply.push(job_id);
        self.send(&reply, false);
        if first {
            // the whole block first
            self.send(&[0x50, 0x12, job_id], false);
        }
    }

    fn validation(&mut self, m: &[u8]) {
        let (kind, job_id, status) = (m[1], m[2], m[3]);
        assert_eq!(status, 0x01, "validation status of job {job_id}");
        let mut r = Reader(&m[4..]);
        let count = usize::from(r.u16());
        let job = self.jobs.get(&job_id).unwrap().clone();
        match kind {
            0x92 => {
                let txs: Vec<Vec<u8>> = (0..count)
                    .map(|_| {
                        let b = r.take(3);
                        let n =
                            usize::from(b[0]) | usize::from(b[1]) << 8 | usize::from(b[2]) << 16;
                        r.take(n).to_vec()
                    })
                    .collect();
                assert_eq!(r.u8(), 0xfe);
                assert!(r.0.is_empty(), "no padding after a block");
                // every transaction parses
                for t in &txs {
                    tx_ids(t);
                }
                if let Some((cb_txid, root)) = job.first_share {
                    assert_eq!(count as u32, job.txn_count, "transaction count");
                    assert_eq!(
                        txs.iter().map(Vec::len).sum::<usize>() as u32,
                        job.txn_size,
                        "size"
                    );
                    let mut level: Vec<[u8; 32]> = std::iter::once(cb_txid)
                        .chain(txs.iter().map(|t| tx_ids(t).0))
                        .collect();
                    while level.len() > 1 {
                        if level.len() % 2 == 1 {
                            level.push(*level.last().unwrap());
                        }
                        level = level.chunks(2).map(|p| sha256d(&[&p[0], &p[1]])).collect();
                    }
                    assert_eq!(level[0], root, "the block's merkle root");
                    println!(
                        "job {job_id}: block of {count} transactions validated against the share's merkle root"
                    );
                } else {
                    println!(
                        "job {job_id}: block of {count} transactions ({} bytes), no share to check it against",
                        txs.iter().map(Vec::len).sum::<usize>()
                    );
                }
                self.jobs.get_mut(&job_id).unwrap().txs = txs;
                self.send(&[0x50, 0x10, job_id], false);
            }
            0x90 => {
                let mut crosscheck = CROSSCHECK;
                for tx in &job.txs {
                    let (_, wtxid) = tx_ids(tx);
                    let id = self.short_id(&wtxid);
                    let mut expected = (id as u32).to_le_bytes().to_vec();
                    expected.extend_from_slice(&((id >> 32) as u16).to_le_bytes());
                    assert_eq!(r.take(6), expected, "short id");
                    crosscheck.iter_mut().zip(wtxid).for_each(|(c, w)| *c ^= w);
                }
                assert_eq!(count, job.txs.len());
                assert_eq!(r.take(32), crosscheck, "crosscheck");
                assert_eq!(r.u8(), 0xfe);
                println!("job {job_id}: {count} short ids and the crosscheck match");
                if count > 0 {
                    let pick = [count as u16 - 1, 0];
                    let mut request = vec![0x50, 0x11, job_id, 2, 0];
                    for i in pick {
                        request.extend_from_slice(&i.to_le_bytes());
                    }
                    self.send(&request, false);
                } else {
                    self.jobs.get_mut(&job_id).unwrap().validated = true;
                }
            }
            0x91 => {
                assert_eq!(count, 2);
                for i in [job.txs.len() - 1, 0] {
                    let b = r.take(3);
                    let n = usize::from(b[0]) | usize::from(b[1]) << 8 | usize::from(b[2]) << 16;
                    assert_eq!(r.take(n), job.txs[i], "transaction {i}");
                }
                assert_eq!(r.u8(), 0xfe);
                println!(
                    "job {job_id}: transactions {} and 0 match",
                    job.txs.len() - 1
                );
                self.jobs.get_mut(&job_id).unwrap().validated = true;
            }
            _ => panic!("validation reply {kind:x}"),
        }
    }
}

fn serve(io: TcpStream, pool: &Keys, min_difficulty: u64, scale: f64, validate_jobs: bool) {
    let mut io = io;
    let mut headers = HeaderKeys::pool_start();
    let mut h = [0u8; 4];
    io.read_exact(&mut h).unwrap();
    let h = headers.decode(h);
    assert_eq!((h.command, h.sealed, h.signed), (CMD_HANDSHAKE, true, true));
    let mut data = vec![0u8; h.len as usize];
    io.read_exact(&mut data).unwrap();
    let n = pool.open_sealed(&mut data).expect("the handshake opens");
    let (msg, sig) = data[..n].split_at(n - SIGNATURE_LEN);
    let client_keys: [u8; 128] = msg[..128].try_into().unwrap();
    let client = PublicKeys {
        signing: client_keys[..32].try_into().unwrap(),
        encryption: client_keys[32..64].try_into().unwrap(),
    };
    assert!(client.verify(msg, sig), "handshake signature");
    let version_end = 128 + msg[128..].iter().position(|&b| b == 0).unwrap();
    assert_eq!(msg[version_end + 1], 0xfe);
    let seed = u32::from_le_bytes(msg[version_end + 2..version_end + 6].try_into().unwrap());
    println!(
        "handshake from {}",
        String::from_utf8_lossy(&msg[128..version_end])
    );
    let session = Keys::generate(&mut rand::thread_rng());
    let mut response = client_keys.to_vec();
    response.extend_from_slice(&session.signing_public());
    response.extend_from_slice(&session.box_public());
    response.extend_from_slice(b"test pool\0");
    let sig = pool.sign(&response);
    response.extend_from_slice(&sig);
    let len = response.len();
    response.resize(len + crypto::SEAL_LEN, 0);
    let client_session_box: [u8; 32] = client_keys[96..].try_into().unwrap();
    let sealed = crypto::seal(
        &client_session_box,
        &mut response,
        len,
        &mut rand::thread_rng(),
    )
    .unwrap();
    let mut headers = HeaderKeys::pool_after_handshake(seed);
    let h = headers.encode(Header {
        len: sealed as u32,
        signed: true,
        sealed: true,
        command: CMD_HANDSHAKE_RESPONSE,
        ..Default::default()
    });
    io.write_all(&h).unwrap();
    io.write_all(&response[..sealed]).unwrap();
    let client_nonces = Nonces::derive(seed, client_keys[64..96].try_into().unwrap());
    let key: [u8; 16] =
        std::array::from_fn(|j| client.signing[j] ^ pool.signing_public()[j] ^ 0x55);
    let mut s = Session {
        io,
        headers,
        nonces: Nonces {
            send: client_nonces.receive,
            receive: client_nonces.send,
        },
        shared: session.shared_key(&client_session_box),
        session,
        siphash: (
            u64::from_le_bytes(key[..8].try_into().unwrap()),
            u64::from_le_bytes(key[8..].try_into().unwrap()),
        ),
        min_target_byte: 63 - min_difficulty.leading_zeros() as u8,
        scale,
        validate_jobs,
        coinbasers: 0,
        jobs: HashMap::new(),
    };
    let mut config = vec![0x99, 1, POOL_SCRIPT.len() as u8];
    config.extend_from_slice(&POOL_SCRIPT);
    config.extend_from_slice(&0x7e57_0001u32.to_le_bytes());
    config.push(b"< test pool >".len() as u8);
    config.extend_from_slice(b"< test pool >");
    config.extend_from_slice(&min_difficulty.to_le_bytes());
    config.extend_from_slice(&[0, 0xfe]);
    s.send(&config, true);
    while let Some(m) = s.receive() {
        match m[0] {
            0x10 => s.coinbaser(&m),
            0x27 => s.pow(&m),
            0x50 => s.validation(&m),
            other => println!("mining command {other:x}"),
        }
    }
    let validated = s.jobs.values().filter(|j| j.validated).count();
    println!(
        "client gone ({validated} of {} jobs validated)",
        s.jobs.len()
    );
}

fn main() {
    let mut args = std::env::args().skip(1);
    let address = args.next().unwrap_or_else(|| "127.0.0.1:28915".into());
    let min_difficulty: u64 = args.next().map_or(1, |d| d.parse().unwrap());
    let scale: f64 = args.next().map_or(1.0, |s| s.parse().unwrap());
    let validate_jobs = args.next().is_some_and(|v| v == "validate");
    let pool = Keys::from_secrets([0x42; 32], [0x43; 32]);
    println!(
        "DATUM test pool on {address}, minimum difficulty {min_difficulty} (x {scale}), key {}{}",
        hex(&pool.signing_public()),
        hex(&pool.box_public())
    );
    let listener = TcpListener::bind(&address).unwrap();
    for io in listener.incoming() {
        let io = io.unwrap();
        println!("client {}", io.peer_addr().unwrap());
        // a failed check panics this client's thread only
        let pool = Keys::from_secrets([0x42; 32], [0x43; 32]);
        let handle =
            std::thread::spawn(move || serve(io, &pool, min_difficulty, scale, validate_jobs));
        if handle.join().is_err() {
            println!("client dropped after a failed check");
        }
    }
}
