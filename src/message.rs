//! The messages: the handshake, and the mining sub-commands of protocol command 5 (the first
//! byte of the command). Messages from the client end with `0xFE` and random padding.

use heapless::Vec;

use crate::crypto::PUBLIC_KEY_LEN;

/// Mining sub-commands.
pub const SUB_COINBASER_REQUEST: u8 = 0x10;
pub const SUB_COINBASER: u8 = 0x11;
pub const SUB_POW: u8 = 0x27;
pub const SUB_VALIDATION: u8 = 0x50;
pub const SUB_SHARE_RESPONSE: u8 = 0x8F;
pub const SUB_CONFIG: u8 = 0x99;
pub const SUB_BLOCK_NOTIFY: u8 = 0xF9;
/// Validation requests; the reply to request `r` is `r | 0x80`.
pub const VALIDATE_SHORT_IDS: u8 = 0x10;
pub const VALIDATE_TXNS: u8 = 0x11;
pub const VALIDATE_BLOCK: u8 = 0x12;
/// End of a message from the client, before its padding.
pub const END: u8 = 0xFE;
/// Validation reply status: done, else why not.
pub const VALIDATION_OK: u8 = 0x01;
pub const VALIDATION_NO_JOB: u8 = 0xF0;
pub const VALIDATION_NO_TEMPLATE: u8 = 0xF1;
pub const VALIDATION_TOO_MANY: u8 = 0xF2;
pub const VALIDATION_BAD_JOB: u8 = 0xF3;
pub const VALIDATION_BAD_IDS: u8 = 0xF4;
/// Jobs the pool keeps per connection.
pub const JOBS: usize = 8;
/// Extranonce of a share: extranonce1 (4 bytes) then extranonce2 (8).
pub const EXTRANONCE_LEN: usize = 12;
/// Longest pool payout script, and pool coinbase tag.
pub const MAX_SCRIPT_LEN: usize = 64;
pub const MAX_TAG_LEN: usize = 64;
/// Version this client says it speaks.
pub const PROTOCOL_VERSION: &str = "v0.5.1-beta";

/// The pool's settings for the client (sub-command 0x99, signed by the pool).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PoolConfig {
    /// Output script the pool is paid to.
    pub payout_script: Vec<u8, MAX_SCRIPT_LEN>,
    /// Identifier of the connection, in the coinbase of its work.
    pub prime_id: u32,
    /// The pool's coinbase tag, first in the coinbase.
    pub coinbase_tag: Vec<u8, MAX_TAG_LEN>,
    /// Lowest share difficulty, a power of two.
    pub min_difficulty: u64,
}

impl PoolConfig {
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut r = Reader(data);
        if r.u8()? != 1 {
            return None;
        }
        let n = usize::from(r.u8()?);
        if n == 0 {
            return None;
        }
        let payout_script = Vec::from_slice(r.take(n)?).ok()?;
        let prime_id = r.u32()?;
        let n = usize::from(r.u8()?);
        let coinbase_tag = Vec::from_slice(r.take(n)?).ok()?;
        let mut min_difficulty = r.u64()?;
        if !min_difficulty.is_power_of_two() {
            // rounded up to a power of two
            min_difficulty = min_difficulty.checked_next_power_of_two()?;
        }
        if r.take(2)? != [0, END] {
            return None;
        }
        Some(PoolConfig {
            payout_script,
            prime_id,
            coinbase_tag,
            min_difficulty,
        })
    }
}

/// What the handshake response carries after the echo of the client's keys.
pub struct HandshakeResponse<'a> {
    pub session_signing: [u8; 32],
    pub session_encryption: [u8; 32],
    /// The pool's message of the day.
    pub motd: &'a [u8],
}

impl<'a> HandshakeResponse<'a> {
    /// Parses the response, checking it echoes `client_keys` (the four public keys of the
    /// handshake).
    pub fn parse(data: &'a [u8], client_keys: &[u8; 4 * PUBLIC_KEY_LEN]) -> Option<Self> {
        let mut r = Reader(data);
        if r.take(4 * PUBLIC_KEY_LEN)? != client_keys {
            return None;
        }
        let session_signing = r.take(32)?.try_into().ok()?;
        let session_encryption = r.take(32)?.try_into().ok()?;
        let rest = r.0;
        let motd = &rest[..rest.iter().position(|&b| b == 0).unwrap_or(rest.len())];
        Some(HandshakeResponse {
            session_signing,
            session_encryption,
            motd,
        })
    }
}

/// A payout output the pool asks for (coinbaser, sub-command 0x11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output<'a> {
    pub value: u64,
    pub script: &'a [u8],
}

/// The pool's split of a coinbase value: its id and outputs.
#[derive(Clone, Copy, Debug)]
pub struct Coinbaser<'a> {
    /// The value it was asked for.
    pub value: u64,
    pub id: u8,
    outputs: &'a [u8],
}

impl<'a> Coinbaser<'a> {
    /// Up to this many outputs are taken.
    pub const MAX_OUTPUTS: usize = 512;

    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let mut r = Reader(data);
        let value = r.u64()?;
        let len = r.u32()? as usize;
        if !(1..32768).contains(&len) {
            return None;
        }
        let body = r.take(len)?;
        let (&id, outputs) = body.split_first()?;
        Some(Coinbaser { value, id, outputs })
    }

    /// The outputs whose running total fits `available`; none if one of them is malformed.
    pub fn outputs(&self, available: u64) -> Outputs<'a> {
        let mut all = Outputs {
            reader: Reader(self.outputs),
            total: 0,
            count: 0,
            available,
            malformed: false,
        };
        while all.next().is_some() {}
        let data = if all.malformed { &[][..] } else { self.outputs };
        Outputs {
            reader: Reader(data),
            total: 0,
            count: 0,
            available,
            malformed: false,
        }
    }
}

/// The outputs of a [`Coinbaser`].
#[derive(Clone)]
pub struct Outputs<'a> {
    reader: Reader<'a>,
    total: u64,
    count: usize,
    available: u64,
    malformed: bool,
}

impl<'a> Iterator for Outputs<'a> {
    type Item = Output<'a>;

    fn next(&mut self) -> Option<Output<'a>> {
        if self.count == Coinbaser::MAX_OUTPUTS || self.reader.0.is_empty() {
            return None;
        }
        let Some(value) = self.reader.u64() else {
            self.malformed = true;
            return None;
        };
        let total = self.total.checked_add(value)?;
        if total > self.available {
            return None;
        }
        let len = self.reader.u8().map_or(0, usize::from);
        let script = match self.reader.take(len) {
            Some(s) if (2..=MAX_SCRIPT_LEN).contains(&len) => s,
            _ => {
                self.malformed = true;
                return None;
            }
        };
        self.total = total;
        self.count += 1;
        Some(Output { value, script })
    }
}

/// The pool's answer to a share (sub-command 0x8F).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ShareResponse {
    pub status: ShareStatus,
    pub nonce: u32,
    /// The share's difficulty exponent (2^n), 0xFF for the pool minimum.
    pub target_byte: u8,
    pub job: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ShareStatus {
    Accepted,
    AcceptedTentatively,
    /// Rejected, with the pool's reason code.
    Rejected(u16),
    Unknown(u8),
}

impl ShareResponse {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 9 {
            return None;
        }
        let status = match data[0] {
            0x50 => ShareStatus::Accepted,
            0x55 => ShareStatus::AcceptedTentatively,
            0x66 => ShareStatus::Rejected(u16::from_le_bytes([data[1], data[2]])),
            s => ShareStatus::Unknown(s),
        };
        Some(ShareResponse {
            status,
            nonce: u32::from_le_bytes(data[3..7].try_into().ok()?),
            target_byte: data[7],
            job: data[8],
        })
    }
}

/// A request of the pool to validate the template of a job (sub-command 0x50).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ValidationRequest {
    /// The short ids of every transaction.
    ShortIds { job: u8 },
    /// These transactions (their indexes in the reply's buffer, [`requested_indexes`]).
    Txns { job: u8, count: u16 },
    /// Every transaction.
    Block { job: u8 },
}

impl ValidationRequest {
    pub fn parse(data: &[u8]) -> Option<Self> {
        let (&kind, rest) = data.split_first()?;
        let job = *rest.first()?;
        Some(match kind {
            VALIDATE_SHORT_IDS => ValidationRequest::ShortIds { job },
            VALIDATE_TXNS => ValidationRequest::Txns {
                job,
                count: u16::from_le_bytes([*rest.get(1)?, *rest.get(2)?]),
            },
            VALIDATE_BLOCK => ValidationRequest::Block { job },
            _ => return None,
        })
    }
}

/// The transaction indexes a [`ValidationRequest::Txns`] asks for, from its data.
pub fn requested_indexes(data: &[u8]) -> impl Iterator<Item = u16> + '_ {
    let count = data
        .get(2..4)
        .map_or(0, |c| u16::from_le_bytes([c[0], c[1]]));
    data.get(4..)
        .unwrap_or(&[])
        .chunks_exact(2)
        .take(usize::from(count))
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
}

/// A proof of work (sub-command 0x27).
#[derive(Clone, Debug)]
pub struct Pow<'a> {
    pub job: u8,
    /// Which coinbase the work used (0xFF: subsidy only).
    pub coinbase_id: u8,
    pub is_block: bool,
    pub subsidy_only: bool,
    pub quickdiff: bool,
    /// The share difficulty exponent written in the coinbase.
    pub target_byte: u8,
    pub ntime: u32,
    pub nonce: u32,
    pub version: u32,
    pub extranonce: [u8; EXTRANONCE_LEN],
    /// Payout address, optionally with `.worker`.
    pub username: &'a str,
}

/// What the pool needs once per job: the block it builds on and its merkle path.
#[derive(Clone, Debug)]
pub struct JobData<'a> {
    /// Previous block hash, internal byte order.
    pub prev_hash: [u8; 32],
    /// Where the target byte sits in the coinbase.
    pub target_byte_index: u16,
    /// nbits, as in the header.
    pub nbits: u32,
    pub coinbaser_id: u8,
    pub height: u32,
    pub coinbase_value: u64,
    pub txn_count: u32,
    pub txn_weight: u32,
    pub txn_size: u32,
    pub txn_sigops: u32,
    /// Merkle path of the coinbase, internal byte order.
    pub merkle_branches: &'a [[u8; 32]],
}

/// A coinbase, around the extranonce.
#[derive(Clone, Copy, Debug)]
pub struct CoinbaseData<'a> {
    pub id: u8,
    pub coinb1: &'a [u8],
    pub coinb2: &'a [u8],
}

/// Writes a POW message into `w`, with the job data and the coinbase when the pool lacks them.
pub fn write_pow(
    w: &mut Writer,
    pow: &Pow,
    job: Option<&JobData>,
    coinbase: Option<&CoinbaseData>,
) -> Option<()> {
    w.u8(SUB_POW)?;
    w.u8(pow.job)?;
    w.u8(pow.coinbase_id)?;
    w.u8(u8::from(pow.is_block) | u8::from(pow.subsidy_only) << 1 | u8::from(pow.quickdiff) << 2)?;
    w.u8(pow.target_byte)?;
    w.u32(pow.ntime)?;
    w.u32(pow.nonce)?;
    w.u32(pow.version)?;
    w.u8(EXTRANONCE_LEN as u8)?;
    w.bytes(&pow.extranonce)?;
    w.bytes(&pow.username.as_bytes()[..pow.username.len().min(384)])?;
    w.u8(0)?;
    // reserved
    w.u32(0)?;
    if let Some(j) = job {
        w.u8(0x01)?;
        w.bytes(&j.prev_hash)?;
        w.u16(j.target_byte_index)?;
        w.u32(j.nbits)?;
        w.u8(j.coinbaser_id)?;
        w.u32(j.height)?;
        w.u64(j.coinbase_value)?;
        w.u32(j.txn_count)?;
        w.u32(j.txn_weight)?;
        w.u32(j.txn_size)?;
        w.u32(j.txn_sigops)?;
        w.u8(u8::try_from(j.merkle_branches.len()).ok()?)?;
        for b in j.merkle_branches {
            w.bytes(b)?;
        }
    }
    if let Some(c) = coinbase {
        w.u8(0x02)?;
        w.u8(c.id)?;
        w.u16(u16::try_from(c.coinb1.len()).ok()?)?;
        w.u16(u16::try_from(c.coinb2.len()).ok()?)?;
        w.bytes(c.coinb1)?;
        w.bytes(c.coinb2)?;
    }
    w.u8(END)
}

/// Writes a coinbaser request: the value to split and the block it is for.
pub fn write_coinbaser_request(w: &mut Writer, value: u64, prev_hash: &[u8; 32]) -> Option<()> {
    w.u8(SUB_COINBASER_REQUEST)?;
    w.u64(value)?;
    w.bytes(prev_hash)?;
    w.u8(END)
}

/// Reads little-endian fields.
#[derive(Clone)]
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

/// Writes little-endian fields into a buffer; every write fails once it is full.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Writer { buf, len: 0 }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn bytes(&mut self, b: &[u8]) -> Option<()> {
        self.buf
            .get_mut(self.len..self.len + b.len())?
            .copy_from_slice(b);
        self.len += b.len();
        Some(())
    }
    pub fn u8(&mut self, v: u8) -> Option<()> {
        self.bytes(&[v])
    }
    pub fn u16(&mut self, v: u16) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }
    pub fn u32(&mut self, v: u32) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }
    pub fn u64(&mut self, v: u64) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }
    /// `n` bytes of `value`: the padding after a message.
    pub fn pad(&mut self, n: usize, value: u8) -> Option<()> {
        self.buf.get_mut(self.len..self.len + n)?.fill(value);
        self.len += n;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pool_config() {
        let mut d = std::vec![1u8, 3, 0x51, 0x52, 0x53];
        d.extend_from_slice(&0x0102_0304u32.to_le_bytes());
        d.extend_from_slice(&[5, b'O', b'C', b'E', b'A', b'N']);
        d.extend_from_slice(&65536u64.to_le_bytes());
        d.extend_from_slice(&[0, END]);
        let c = PoolConfig::parse(&d).unwrap();
        assert_eq!(c.payout_script.as_slice(), &[0x51, 0x52, 0x53]);
        assert_eq!((c.prime_id, c.min_difficulty), (0x0102_0304, 65536));
        assert_eq!(c.coinbase_tag.as_slice(), b"OCEAN");
        // not a power of two: rounded up
        let n = d.len();
        d[n - 10..n - 2].copy_from_slice(&5000u64.to_le_bytes());
        assert_eq!(PoolConfig::parse(&d).unwrap().min_difficulty, 8192);
        d[0] = 2;
        assert_eq!(PoolConfig::parse(&d), None);
    }

    #[test]
    fn coinbaser_outputs_stop_at_the_value() {
        let mut body = std::vec![7u8];
        for (v, s) in [
            (1000u64, &[0x00, 0x14][..]),
            (2000, &[0x51, 0x20, 1]),
            (5000, &[0x6a, 0]),
        ] {
            body.extend_from_slice(&v.to_le_bytes());
            body.push(s.len() as u8);
            body.extend_from_slice(s);
        }
        let mut d = 9000u64.to_le_bytes().to_vec();
        d.extend_from_slice(&(body.len() as u32).to_le_bytes());
        d.extend_from_slice(&body);
        let c = Coinbaser::parse(&d).unwrap();
        assert_eq!((c.value, c.id), (9000, 7));
        let all: std::vec::Vec<_> = c.outputs(9000).collect();
        assert_eq!(all.len(), 3);
        assert_eq!(
            all[1],
            Output {
                value: 2000,
                script: &[0x51, 0x20, 1]
            }
        );
        // only what fits 3500 sats
        assert_eq!(c.outputs(3500).count(), 2);
        // a script too short anywhere: none
        let n = d.len();
        d[n - 3] = 1;
        assert_eq!(Coinbaser::parse(&d).unwrap().outputs(9000).count(), 0);
    }

    #[test]
    fn share_responses() {
        let mut d = [0x66, 0x15, 0x00, 0x78, 0x56, 0x34, 0x12, 16, 3];
        let r = ShareResponse::parse(&d).unwrap();
        assert_eq!(r.status, ShareStatus::Rejected(21));
        assert_eq!((r.nonce, r.target_byte, r.job), (0x1234_5678, 16, 3));
        d[0] = 0x50;
        assert_eq!(
            ShareResponse::parse(&d).unwrap().status,
            ShareStatus::Accepted
        );
        assert_eq!(ShareResponse::parse(&d[..8]), None);
    }

    #[test]
    fn validation_requests() {
        assert_eq!(
            ValidationRequest::parse(&[0x10, 4]),
            Some(ValidationRequest::ShortIds { job: 4 })
        );
        let d = [0x11, 2, 2, 0, 5, 0, 9, 1];
        assert_eq!(
            ValidationRequest::parse(&d),
            Some(ValidationRequest::Txns { job: 2, count: 2 })
        );
        assert_eq!(
            requested_indexes(&d).collect::<std::vec::Vec<_>>(),
            [5, 0x109]
        );
        assert_eq!(ValidationRequest::parse(&[0x13, 1]), None);
    }

    #[test]
    fn a_pow_with_its_job_and_coinbase() {
        let mut buf = [0u8; 512];
        let mut w = Writer::new(&mut buf);
        let pow = Pow {
            job: 1,
            coinbase_id: 3,
            is_block: false,
            subsidy_only: false,
            quickdiff: true,
            target_byte: 16,
            ntime: 0x6600_0000,
            nonce: 0x1234_5678,
            version: 0x2000_0000,
            extranonce: [9; 12],
            username: "bc1qaddress.worker",
        };
        let branches = [[0xab; 32]];
        let job = JobData {
            prev_hash: [1; 32],
            target_byte_index: 50,
            nbits: 0x1703_0ecd,
            coinbaser_id: 7,
            height: 900_000,
            coinbase_value: 312_500_000,
            txn_count: 1,
            txn_weight: 400,
            txn_size: 100,
            txn_sigops: 4,
            merkle_branches: &branches,
        };
        let cb = CoinbaseData {
            id: 3,
            coinb1: &[1, 2],
            coinb2: &[3],
        };
        write_pow(&mut w, &pow, Some(&job), Some(&cb)).unwrap();
        let n = w.len();
        assert_eq!(&buf[..5], &[SUB_POW, 1, 3, 4, 16]);
        assert_eq!(&buf[5..9], &0x6600_0000u32.to_le_bytes());
        assert_eq!(buf[17], 12);
        assert_eq!(&buf[30..48], b"bc1qaddress.worker");
        assert_eq!(buf[48], 0);
        // after 4 reserved bytes, the job data
        assert_eq!(buf[53], 0x01);
        let job_len = 1 + 32 + 2 + 4 + 1 + 4 + 8 + 16 + 1 + 32;
        assert_eq!(buf[53 + job_len], 0x02);
        assert_eq!(&buf[53 + job_len + 1..53 + job_len + 6], &[3, 2, 0, 1, 0]);
        assert_eq!(buf[n - 1], END);
    }
}
