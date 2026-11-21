//! Client of the DATUM protocol, the encrypted link between a DATUM gateway and its pool.

#![no_std]

#[cfg(test)]
extern crate std;

#[macro_use]
mod fmt;

pub mod client;
pub mod crypto;
pub mod frame;
pub mod message;
pub mod work;
