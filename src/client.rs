//! The client: the handshake with the pool, then its messages and the client's commands, over
//! any byte stream (`embedded-io-async`).
//!
//! [`Client::connect`] sends the handshake (the client's long-term and session keys, signed by
//! the long-term key and sealed to the pool), takes the pool's response (its session keys) and
//! its configuration. Then [`Client::poll`] reads the pool's messages without waiting, and the
//! client sends its proofs of work, coinbaser requests and the validation replies, which are
//! encrypted while they are sent, from the job's [`Template`].

use embedded_io_async::{Read, ReadReady, Write};
use rand_core::{CryptoRng, RngCore};

use crate::crypto::{self, Keys, MAC_LEN, PUBLIC_KEY_LEN, PublicKeys, SIGNATURE_LEN, SharedKey};
use crate::frame::{
    CMD_HANDSHAKE, CMD_HANDSHAKE_RESPONSE, CMD_INFO, CMD_MINING, HEADER_LEN, Header, HeaderKeys,
    MAX_COMMAND_LEN, Nonces, increment,
};
use crate::message::{
    self, CoinbaseData, Coinbaser, END, HandshakeResponse, JOBS, JobData, PROTOCOL_VERSION,
    PoolConfig, Pow, ShareResponse, VALIDATE_BLOCK, VALIDATE_SHORT_IDS, VALIDATE_TXNS,
    VALIDATION_BAD_IDS, VALIDATION_BAD_JOB, VALIDATION_NO_JOB, VALIDATION_OK, VALIDATION_TOO_MANY,
    ValidationRequest, Writer,
};

/// Most transactions a template may have for the pool to validate it.
pub const MAX_TXNS: usize = 16383;
/// Starting point of the XOR of the wtxids in a short id list.
const CROSSCHECK: [u8; 32] = [
    0xA3, 0x4F, 0xC1, 0x9C, 0x5E, 0x88, 0x76, 0x12, 0x0A, 0x79, 0x3E, 0xF1, 0x6C, 0x93, 0x54, 0xAF,
    0xB8, 0x1D, 0xE8, 0x5A, 0x20, 0xC7, 0x94, 0x38, 0x6F, 0xA1, 0x02, 0xD9, 0x4A, 0x7B, 0xF0, 0x11,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The stream failed or was closed.
    Network,
    /// A message could not be decrypted, or its signature is not the pool's.
    Crypto,
    /// The pool's handshake response does not echo the client's keys, or its configuration is
    /// malformed or unsigned.
    Handshake,
    /// A message from the pool is longer than the receive buffer.
    TooLong(u32),
    /// A message for the pool does not fit the send buffer.
    SendBuffer,
}

/// A transaction template, as the pool may ask to validate it.
pub trait Template {
    /// Number of transactions (the coinbase excluded).
    fn txn_count(&self) -> usize;
    /// The wtxid of transaction `i`, internal byte order.
    fn wtxid(&self, i: usize) -> [u8; 32];
    /// The serialized transaction `i`, with its witness.
    fn raw_tx(&self, i: usize) -> &[u8];
}

/// What the pool sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Event {
    /// The split of a coinbase value: [`Client::coinbaser`].
    Coinbaser {
        value: u64,
    },
    /// The pool asks to validate a job's template: answer with [`Client::reply_validation`].
    Validation(ValidationRequest),
    Share(ShareResponse),
    /// A new block: get a new template now.
    BlockNotify,
    /// A message for the log: [`Client::info`].
    Info,
    /// A new configuration: [`Client::config`].
    Config,
}

/// A message read, decrypted and authenticated.
#[derive(Clone, Copy)]
struct Message {
    command: u8,
    len: usize,
    signed: bool,
}

/// What the pool has of each job.
#[derive(Clone, Copy, Default)]
struct JobState {
    merkle: bool,
    /// Coinbase ids sent, as bits (bit 8: subsidy only).
    coinbases: u16,
}

pub struct Client<'b, IO> {
    io: IO,
    identity: Keys,
    session: Keys,
    pool: PublicKeys,
    pool_session: PublicKeys,
    shared: Option<SharedKey>,
    headers: HeaderKeys,
    nonces: Nonces,
    header_buf: [u8; HEADER_LEN],
    header_have: usize,
    header: Option<Header>,
    rx: &'b mut [u8],
    rx_have: usize,
    /// Length of the last message's plaintext, at the start of `rx`.
    message_len: usize,
    tx: &'b mut [u8],
    config: Option<PoolConfig>,
    jobs: [JobState; JOBS],
    motd: heapless::Vec<u8, 256>,
}

/// Random padding after a message: 1 to `max` bytes of one random value.
fn pad<R: RngCore>(w: &mut Writer, max: u32, rng: &mut R) -> Option<()> {
    let n = 1 + (rng.next_u32() % max) as usize;
    w.pad(n, rng.next_u32() as u8)
}

impl<'b, IO: Read + ReadReady + Write> Client<'b, IO> {
    /// Runs the handshake and waits for the pool's configuration. `identity` are the client's
    /// long-term keys (new for each start of the gateway), `user_agent` follows the protocol
    /// version in the handshake. `rx` holds the longest message from the pool (32 KiB covers
    /// them all), `tx` the longest message for it except validation replies (8 KiB).
    pub async fn connect<R: RngCore + CryptoRng>(
        io: IO,
        rx: &'b mut [u8],
        tx: &'b mut [u8],
        identity: Keys,
        pool: PublicKeys,
        user_agent: &str,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let session = Keys::generate(rng);
        let mut client = Client {
            io,
            identity,
            session,
            pool,
            pool_session: pool,
            shared: None,
            headers: HeaderKeys::default(),
            nonces: Nonces::derive(0, &[0; 32]),
            header_buf: [0; HEADER_LEN],
            header_have: 0,
            header: None,
            rx,
            rx_have: 0,
            message_len: 0,
            tx,
            config: None,
            jobs: [JobState::default(); JOBS],
            motd: heapless::Vec::new(),
        };
        client.send_handshake(user_agent, rng).await?;
        loop {
            let Some(m) = client.read_message(true).await? else {
                continue;
            };
            match m.command {
                CMD_HANDSHAKE_RESPONSE if client.shared.is_none() => {
                    if !m.signed {
                        return Err(Error::Handshake);
                    }
                    let keys = client.handshake_keys();
                    let response = HandshakeResponse::parse(&client.rx[..m.len], &keys)
                        .ok_or(Error::Handshake)?;
                    client.pool_session = PublicKeys {
                        signing: response.session_signing,
                        encryption: response.session_encryption,
                    };
                    client.shared = Some(client.session.shared_key(&response.session_encryption));
                    let motd = &response.motd[..response.motd.len().min(256)];
                    client.motd = heapless::Vec::from_slice(motd).unwrap_or_default();
                    info!("DATUM handshake done");
                }
                CMD_MINING if client.shared.is_some() => {
                    if let Some(Event::Config) = client.dispatch(m)? {
                        return Ok(client);
                    }
                }
                _ => {}
            }
        }
    }

    /// The client's four public keys, as the handshake carries them.
    fn handshake_keys(&self) -> [u8; 4 * PUBLIC_KEY_LEN] {
        let mut keys = [0u8; 4 * PUBLIC_KEY_LEN];
        keys[..32].copy_from_slice(&self.identity.signing_public());
        keys[32..64].copy_from_slice(&self.identity.box_public());
        keys[64..96].copy_from_slice(&self.session.signing_public());
        keys[96..].copy_from_slice(&self.session.box_public());
        keys
    }

    async fn send_handshake<R: RngCore + CryptoRng>(
        &mut self,
        user_agent: &str,
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut buf = [0u8; 1024];
        let seed = rng.next_u32();
        let keys = self.handshake_keys();
        let mut w = Writer::new(&mut buf);
        (|| {
            w.bytes(&keys)?;
            w.bytes(PROTOCOL_VERSION.as_bytes())?;
            w.u8(b'/')?;
            w.bytes(&user_agent.as_bytes()[..user_agent.len().min(127)])?;
            w.u8(0)?;
            w.u8(END)?;
            w.u32(seed)?;
            pad(&mut w, 200, rng)
        })()
        .ok_or(Error::SendBuffer)?;
        let len = w.len();
        let signature = self.identity.sign(&buf[..len]);
        buf[len..len + SIGNATURE_LEN].copy_from_slice(&signature);
        let sealed = crypto::seal(&self.pool.encryption, &mut buf, len + SIGNATURE_LEN, rng)
            .ok_or(Error::SendBuffer)?;
        let h = self.headers.encode(Header {
            len: sealed as u32,
            signed: true,
            sealed: true,
            encrypted: false,
            command: CMD_HANDSHAKE,
        });
        self.headers = HeaderKeys::after_handshake(seed);
        self.nonces = Nonces::derive(seed, &self.session.signing_public());
        self.write(&h).await?;
        self.write(&buf[..sealed]).await?;
        self.io.flush().await.map_err(|_| Error::Network)
    }

    async fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        self.io.write_all(data).await.map_err(|_| Error::Network)
    }

    /// Reads into `buf` what the stream has, waiting for it when `wait`; 0 when nothing came.
    async fn fill(io: &mut IO, buf: &mut [u8], wait: bool) -> Result<usize, Error> {
        if !wait && !io.read_ready().map_err(|_| Error::Network)? {
            return Ok(0);
        }
        match io.read(buf).await {
            Ok(0) | Err(_) => Err(Error::Network),
            Ok(n) => Ok(n),
        }
    }

    /// Reads the next message, decrypts it and checks its signature; its plaintext is then at
    /// the start of `rx`. `Ok(None)` without `wait` when the stream has nothing more for now,
    /// and for an unauthenticated message, which is skipped.
    async fn read_message(&mut self, wait: bool) -> Result<Option<Message>, Error> {
        loop {
            let header = match self.header {
                Some(h) => h,
                None => {
                    let n =
                        Self::fill(&mut self.io, &mut self.header_buf[self.header_have..], wait)
                            .await?;
                    if n == 0 {
                        return Ok(None);
                    }
                    self.header_have += n;
                    if self.header_have < HEADER_LEN {
                        continue;
                    }
                    self.header_have = 0;
                    let h = self.headers.decode(self.header_buf);
                    if h.len as usize > self.rx.len() {
                        return Err(Error::TooLong(h.len));
                    }
                    self.header = Some(h);
                    self.rx_have = 0;
                    h
                }
            };
            let len = header.len as usize;
            if self.rx_have < len {
                let n = Self::fill(&mut self.io, &mut self.rx[self.rx_have..len], wait).await?;
                if n == 0 {
                    return Ok(None);
                }
                self.rx_have += n;
                if self.rx_have < len {
                    continue;
                }
            }
            self.header = None;
            return self.open(header);
        }
    }

    /// Decrypts the message in `rx` and checks its signature.
    fn open(&mut self, h: Header) -> Result<Option<Message>, Error> {
        let mut len = h.len as usize;
        let mut authenticated = false;
        if h.sealed && h.encrypted {
            return Err(Error::Crypto);
        }
        if h.sealed {
            len = self
                .session
                .open_sealed(&mut self.rx[..len])
                .ok_or(Error::Crypto)?;
        }
        if h.encrypted {
            let shared = self.shared.as_ref().ok_or(Error::Crypto)?;
            let n = shared
                .open(&self.nonces.receive, &mut self.rx[..len])
                .ok_or(Error::Crypto)?;
            increment(&mut self.nonces.receive);
            self.rx.copy_within(MAC_LEN..MAC_LEN + n, 0);
            len = n;
            authenticated = true;
        }
        if h.signed {
            if len < SIGNATURE_LEN {
                return Err(Error::Crypto);
            }
            let keys = if self.shared.is_some() {
                &self.pool_session
            } else {
                &self.pool
            };
            let (data, signature) = self.rx[..len].split_at(len - SIGNATURE_LEN);
            if !keys.verify(data, signature) {
                return Err(Error::Crypto);
            }
            len -= SIGNATURE_LEN;
            authenticated = true;
        }
        if !authenticated {
            debug!("unauthenticated DATUM command {} skipped", h.command);
            return Ok(None);
        }
        self.message_len = len;
        Ok(Some(Message {
            command: h.command,
            len,
            signed: h.signed,
        }))
    }

    /// Reads what the pool sent without waiting: an event, or `None` when there is nothing
    /// more for now.
    pub async fn poll(&mut self) -> Result<Option<Event>, Error> {
        loop {
            if self.header.is_none() && self.header_have == 0 && !self.ready()? {
                return Ok(None);
            }
            let Some(m) = self.read_message(false).await? else {
                if self.header.is_some() || self.header_have > 0 {
                    // a message still coming
                    return Ok(None);
                }
                continue;
            };
            if let Some(event) = self.dispatch(m)? {
                return Ok(Some(event));
            }
        }
    }

    fn ready(&mut self) -> Result<bool, Error> {
        self.io.read_ready().map_err(|_| Error::Network)
    }

    fn dispatch(&mut self, m: Message) -> Result<Option<Event>, Error> {
        let data = &self.rx[..m.len];
        Ok(match m.command {
            CMD_INFO => Some(Event::Info),
            CMD_MINING => {
                let Some((&sub, rest)) = data.split_first() else {
                    return Ok(None);
                };
                match sub {
                    message::SUB_CONFIG => {
                        if !m.signed {
                            return Err(Error::Handshake);
                        }
                        let config = PoolConfig::parse(rest).ok_or(Error::Handshake)?;
                        info!(
                            "DATUM configuration: prime id {:x}, minimum difficulty {}",
                            config.prime_id, config.min_difficulty
                        );
                        self.config = Some(config);
                        Some(Event::Config)
                    }
                    message::SUB_COINBASER => {
                        Coinbaser::parse(rest).map(|c| Event::Coinbaser { value: c.value })
                    }
                    message::SUB_VALIDATION => {
                        ValidationRequest::parse(rest).map(Event::Validation)
                    }
                    message::SUB_SHARE_RESPONSE => ShareResponse::parse(rest).map(Event::Share),
                    message::SUB_BLOCK_NOTIFY => Some(Event::BlockNotify),
                    _ => {
                        warn!("unknown DATUM mining command {:x}", sub);
                        None
                    }
                }
            }
            _ => None,
        })
    }

    /// The pool's configuration.
    pub fn config(&self) -> &PoolConfig {
        self.config.as_ref().expect("connect waits for it")
    }

    /// The pool's message of the day, from its handshake response.
    pub fn motd(&self) -> &[u8] {
        &self.motd
    }

    /// The coinbaser of the last [`Event::Coinbaser`].
    pub fn coinbaser(&self) -> Option<Coinbaser<'_>> {
        Coinbaser::parse(self.rx.get(1..self.message_len)?)
    }

    /// The text of the last [`Event::Info`].
    pub fn info(&self) -> &[u8] {
        let data = &self.rx[..self.message_len];
        &data[..data.iter().position(|&b| b == 0).unwrap_or(data.len())]
    }

    /// A new job at `index` (0 to 7): the pool forgets the job that had it.
    pub fn new_job(&mut self, index: u8) {
        if let Some(j) = self.jobs.get_mut(usize::from(index)) {
            *j = JobState::default();
        }
    }

    /// Encrypts the mining command `tx[..len]` and sends it.
    async fn send_mining(&mut self, len: usize) -> Result<(), Error> {
        let shared = self.shared.as_ref().ok_or(Error::Crypto)?;
        let mac = shared.seal_in_place(&self.nonces.send, &mut self.tx[..len]);
        increment(&mut self.nonces.send);
        let h = self.headers.encode(Header {
            len: (len + MAC_LEN) as u32,
            encrypted: true,
            command: CMD_MINING,
            ..Default::default()
        });
        self.io.write_all(&h).await.map_err(|_| Error::Network)?;
        self.io.write_all(&mac).await.map_err(|_| Error::Network)?;
        self.io
            .write_all(&self.tx[..len])
            .await
            .map_err(|_| Error::Network)?;
        self.io.flush().await.map_err(|_| Error::Network)
    }

    /// Asks the pool to split `value` for a coinbase on the block after `prev_hash` (internal
    /// byte order); the answer comes as [`Event::Coinbaser`].
    pub async fn request_coinbaser<R: RngCore>(
        &mut self,
        value: u64,
        prev_hash: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), Error> {
        let mut w = Writer::new(self.tx);
        message::write_coinbaser_request(&mut w, value, prev_hash).ok_or(Error::SendBuffer)?;
        pad(&mut w, 80, rng).ok_or(Error::SendBuffer)?;
        let len = w.len();
        self.send_mining(len).await
    }

    /// Sends a proof of work, with the job's data and coinbase the first time the pool needs
    /// them.
    pub async fn submit<R: RngCore>(
        &mut self,
        pow: &Pow<'_>,
        job: &JobData<'_>,
        coinbase: &CoinbaseData<'_>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let slot = usize::from(pow.job) % JOBS;
        let state = self.jobs[slot];
        let bit = if pow.subsidy_only {
            8
        } else {
            coinbase.id.min(7)
        };
        let send_job = !state.merkle;
        let send_coinbase = state.coinbases & (1 << bit) == 0;
        let mut w = Writer::new(self.tx);
        message::write_pow(
            &mut w,
            pow,
            send_job.then_some(job),
            send_coinbase.then_some(coinbase),
        )
        .ok_or(Error::SendBuffer)?;
        pad(&mut w, 80, rng).ok_or(Error::SendBuffer)?;
        let len = w.len();
        self.send_mining(len).await?;
        let s = &mut self.jobs[slot];
        s.merkle = true;
        s.coinbases |= 1 << bit;
        Ok(())
    }

    /// Answers the last [`Event::Validation`] from `template`, the template of the job it names
    /// (`None` when the client has no such job).
    pub async fn reply_validation<R: RngCore>(
        &mut self,
        request: ValidationRequest,
        template: Option<&dyn Template>,
        rng: &mut R,
    ) -> Result<(), Error> {
        let (kind, job) = match request {
            ValidationRequest::ShortIds { job } => (VALIDATE_SHORT_IDS, job),
            ValidationRequest::Txns { job, .. } => (VALIDATE_TXNS, job),
            ValidationRequest::Block { job } => (VALIDATE_BLOCK, job),
        };
        let refusal = match template {
            _ if usize::from(job) >= JOBS => Some((0xFF, VALIDATION_BAD_JOB)),
            None => Some((job, VALIDATION_NO_JOB)),
            Some(t) if kind == VALIDATE_SHORT_IDS && t.txn_count() > MAX_TXNS => {
                Some((job, VALIDATION_TOO_MANY))
            }
            Some(t) if kind == VALIDATE_TXNS && !self.indexes_valid(t.txn_count()) => {
                Some((job, VALIDATION_BAD_IDS))
            }
            Some(_) => None,
        };
        match (refusal, template) {
            (Some((job, status)), _) => {
                let mut w = Writer::new(self.tx);
                (|| {
                    w.u8(message::SUB_VALIDATION)?;
                    w.u8(kind | 0x80)?;
                    w.u8(job)?;
                    w.u8(status)?;
                    pad(&mut w, 100, rng)
                })()
                .ok_or(Error::SendBuffer)?;
                let len = w.len();
                self.send_mining(len).await
            }
            (None, Some(template)) => {
                let mut pieces = Pieces::new(kind, job, template, &self.identity, &self.pool, rng);
                // the request (after the sub-command byte) stays at the start of `rx`
                pieces.count = match kind {
                    VALIDATE_TXNS => {
                        message::requested_indexes(&self.rx[1..self.message_len]).count()
                    }
                    _ => template.txn_count(),
                };
                self.send_pieces(&mut pieces).await
            }
            (None, None) => unreachable!("a missing template is refused"),
        }
    }

    fn indexes_valid(&self, count: usize) -> bool {
        let data = &self.rx[1..self.message_len];
        let Some(n) = data
            .get(2..4)
            .map(|c| usize::from(u16::from_le_bytes([c[0], c[1]])))
        else {
            return false;
        };
        n > 0
            && n <= count
            && data.len() >= 4 + 2 * n
            && message::requested_indexes(data).all(|i| usize::from(i) < count)
    }

    /// Sends a mining command made of pieces, encrypting it as it goes: once over the pieces for
    /// the MAC, once more for the ciphertext.
    async fn send_pieces(&mut self, pieces: &mut Pieces<'_>) -> Result<(), Error> {
        let len = pieces.total_len(self.rx);
        if len + MAC_LEN > MAX_COMMAND_LEN {
            return Err(Error::SendBuffer);
        }
        let shared = self.shared.clone().ok_or(Error::Crypto)?;
        let mut stream = shared.stream(&self.nonces.send);
        let mut chunk = [0u8; 512];
        pieces.rewind();
        loop {
            let n = pieces.next(self.rx, &mut chunk);
            if n == 0 {
                break;
            }
            stream.absorb(&chunk[..n]);
        }
        let mac = stream.finish_mac();
        increment(&mut self.nonces.send);
        let h = self.headers.encode(Header {
            len: (len + MAC_LEN) as u32,
            encrypted: true,
            command: CMD_MINING,
            ..Default::default()
        });
        self.write(&h).await?;
        self.write(&mac).await?;
        pieces.rewind();
        loop {
            let n = pieces.next(self.rx, &mut chunk);
            if n == 0 {
                break;
            }
            stream.encrypt(&mut chunk[..n]);
            self.io
                .write_all(&chunk[..n])
                .await
                .map_err(|_| Error::Network)?;
        }
        self.io.flush().await.map_err(|_| Error::Network)
    }
}

/// The bytes of a validation reply, produced in order, as many times as needed: the reply
/// header, one item per transaction (a 6-byte short id, or a 3-byte size and the transaction),
/// the trailer (the wtxid crosscheck for short ids, then `0xFE`), the padding.
struct Pieces<'a> {
    kind: u8,
    job: u8,
    template: &'a dyn Template,
    count: usize,
    siphash_key: (u64, u64),
    padding: (usize, u8),
    stage: u8,
    item: usize,
    offset: usize,
    crosscheck: [u8; 32],
}

impl<'a> Pieces<'a> {
    fn new<R: RngCore>(
        kind: u8,
        job: u8,
        template: &'a dyn Template,
        identity: &Keys,
        pool: &PublicKeys,
        rng: &mut R,
    ) -> Self {
        let mine = identity.signing_public();
        let key: [u8; 16] = core::array::from_fn(|j| mine[j] ^ pool.signing[j] ^ 0x55);
        let padding = if kind == VALIDATE_BLOCK {
            // the whole block is sent without padding
            (0, 0)
        } else {
            (1 + (rng.next_u32() % 111) as usize, rng.next_u32() as u8)
        };
        Pieces {
            kind,
            job,
            template,
            count: 0,
            siphash_key: (
                u64::from_le_bytes(key[..8].try_into().unwrap()),
                u64::from_le_bytes(key[8..].try_into().unwrap()),
            ),
            padding,
            stage: 0,
            item: 0,
            offset: 0,
            crosscheck: CROSSCHECK,
        }
    }

    fn rewind(&mut self) {
        self.stage = 0;
        self.item = 0;
        self.offset = 0;
        self.crosscheck = CROSSCHECK;
    }

    /// The transaction of item `n`: an index the request names, or `n`.
    fn tx_index(&self, rx: &[u8], n: usize) -> usize {
        match self.kind {
            // the request: sub-command, kind, job, count (2), then the indexes
            VALIDATE_TXNS => usize::from(u16::from_le_bytes([rx[5 + 2 * n], rx[6 + 2 * n]])),
            _ => n,
        }
    }

    fn total_len(&self, rx: &[u8]) -> usize {
        let items: usize = match self.kind {
            VALIDATE_SHORT_IDS => self.count * 6 + 32,
            _ => (0..self.count)
                .map(|n| 3 + self.template.raw_tx(self.tx_index(rx, n)).len())
                .sum(),
        };
        6 + items + 1 + self.padding.0
    }

    fn short_id(&self, wtxid: &[u8; 32]) -> u64 {
        use core::hash::Hasher;
        let mut h =
            siphasher::sip::SipHasher24::new_with_keys(self.siphash_key.0, self.siphash_key.1);
        h.write(wtxid);
        h.finish()
    }

    /// Copies `unit[offset..]` into `out`; true once the unit is done.
    fn emit(&mut self, unit: &[u8], out: &mut [u8], w: &mut usize) -> bool {
        let n = (unit.len() - self.offset).min(out.len() - *w);
        out[*w..*w + n].copy_from_slice(&unit[self.offset..self.offset + n]);
        *w += n;
        self.offset += n;
        if self.offset == unit.len() {
            self.offset = 0;
            true
        } else {
            false
        }
    }

    /// Fills `out` with the next bytes; 0 at the end.
    fn next(&mut self, rx: &[u8], out: &mut [u8]) -> usize {
        let mut w = 0;
        while w < out.len() {
            match self.stage {
                0 => {
                    let count = self.count as u16;
                    let unit = [
                        message::SUB_VALIDATION,
                        self.kind | 0x80,
                        self.job,
                        VALIDATION_OK,
                        count as u8,
                        (count >> 8) as u8,
                    ];
                    if self.emit(&unit, out, &mut w) {
                        self.stage = 1;
                    }
                }
                1 if self.item == self.count => self.stage = 2,
                1 => {
                    let i = self.tx_index(rx, self.item);
                    if self.kind == VALIDATE_SHORT_IDS {
                        let wtxid = self.template.wtxid(i);
                        let id = self.short_id(&wtxid);
                        let mut unit = [0u8; 6];
                        unit[..4].copy_from_slice(&(id as u32).to_le_bytes());
                        unit[4..].copy_from_slice(&((id >> 32) as u16).to_le_bytes());
                        if self.emit(&unit, out, &mut w) {
                            self.crosscheck
                                .iter_mut()
                                .zip(wtxid)
                                .for_each(|(c, b)| *c ^= b);
                            self.item += 1;
                        }
                    } else {
                        let tx = self.template.raw_tx(i);
                        let total = 3 + tx.len();
                        let n = (total - self.offset).min(out.len() - w);
                        for k in 0..n {
                            let at = self.offset + k;
                            out[w + k] = if at < 3 {
                                (tx.len() as u32).to_le_bytes()[at]
                            } else {
                                tx[at - 3]
                            };
                        }
                        w += n;
                        self.offset += n;
                        if self.offset == total {
                            self.offset = 0;
                            self.item += 1;
                        }
                    }
                }
                2 => {
                    let mut unit = [0u8; 33];
                    let len = if self.kind == VALIDATE_SHORT_IDS {
                        unit[..32].copy_from_slice(&self.crosscheck);
                        unit[32] = END;
                        33
                    } else {
                        unit[0] = END;
                        1
                    };
                    if self.emit(&unit[..len], out, &mut w) {
                        self.stage = 3;
                    }
                }
                3 if self.offset < self.padding.0 => {
                    let n = (self.padding.0 - self.offset).min(out.len() - w);
                    out[w..w + n].fill(self.padding.1);
                    w += n;
                    self.offset += n;
                }
                _ => break,
            }
        }
        w
    }
}
