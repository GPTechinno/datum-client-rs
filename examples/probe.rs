//! Connects to a DATUM pool, prints its message of the day and configuration, and asks it to
//! split a coinbase value.
//!
//! ```text
//! cargo run --example probe -- [host:port] [pool public key, 128 hex digits] [prev block hash]
//! ```

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use datum_client::client::{Client, Event};
use datum_client::crypto::{Keys, PublicKeys};
use embedded_io_async::{ErrorKind, Read, ReadReady, Write};

const OCEAN: &str = "datum-beta1.mine.ocean.xyz:28915";
const OCEAN_KEY: &str = "f21f2f0ef0aa1970468f22bad9bb7f4535146f8e4a8f646bebc93da3d89b1406f40d032f09a417d94dc068055df654937922d2c89522e3e8f6f0e649de473003";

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
impl ReadReady for Stream {
    fn read_ready(&mut self) -> Result<bool, ErrorKind> {
        self.0.set_nonblocking(true).unwrap();
        let r = match self.0.peek(&mut [0]) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(_) => true,
        };
        self.0.set_nonblocking(false).unwrap();
        Ok(r)
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let address = args.next().unwrap_or_else(|| OCEAN.into());
    let key = args.next().unwrap_or_else(|| OCEAN_KEY.into());
    let prev_hash: [u8; 32] = args
        .next()
        .map(|h| {
            let mut b: Vec<u8> = (0..64)
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect();
            b.reverse(); // display order to internal
            b.try_into().unwrap()
        })
        .unwrap_or([0; 32]);
    let pool = PublicKeys::from_hex(&key).expect("pool key");
    let stream = TcpStream::connect(&address).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut rng = rand::thread_rng();
    embassy_futures::block_on(async {
        let identity = Keys::generate(&mut rng);
        let (mut rx, mut tx) = (vec![0u8; 32768], vec![0u8; 8192]);
        let mut client = Client::connect(
            Stream(stream),
            &mut rx,
            &mut tx,
            identity,
            pool,
            "datum-client-rs probe",
            &mut rng,
        )
        .await
        .expect("handshake");
        println!("motd: {:?}", String::from_utf8_lossy(client.motd()));
        let c = client.config();
        println!(
            "config: payout script {:02x?}, prime id {:08x}, tag {:?}, minimum difficulty {}",
            c.payout_script.as_slice(),
            c.prime_id,
            String::from_utf8_lossy(&c.coinbase_tag),
            c.min_difficulty
        );
        client
            .request_coinbaser(312_500_000, &prev_hash, &mut rng)
            .await
            .expect("request");
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            match client.poll().await {
                Ok(Some(Event::Coinbaser { value })) => {
                    let cb = client.coinbaser().unwrap();
                    let outputs: Vec<_> = cb.outputs(value).collect();
                    let total: u64 = outputs.iter().map(|o| o.value).sum();
                    println!(
                        "coinbaser {} for {} sats: {} outputs, {} sats",
                        cb.id,
                        value,
                        outputs.len(),
                        total
                    );
                    for o in outputs.iter().take(3) {
                        println!("  {} sats to {:02x?}", o.value, o.script);
                    }
                    break;
                }
                Ok(Some(Event::Info)) => {
                    println!("info: {:?}", String::from_utf8_lossy(client.info()))
                }
                Ok(Some(e)) => println!("event {e:?}"),
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => {
                    println!("error {e:?}");
                    break;
                }
            }
        }
    });
}
