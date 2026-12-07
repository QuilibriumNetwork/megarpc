//! Fraxtal for megarpc: an OP Stack chain whose execution is OP's except at three of its forks'
//! activation blocks, which put Frax's tokens and oracles behind Fraxtal's proxy ([`migrations`]:
//! fraxtal-op-geth's, LGPL-3.0, ported). Its schedule is the superchain registry's to Granite and
//! its own after ([`spec`]); its fees are OP's, so the indexer's family is OP's.

pub mod config;
pub mod executor;
mod launch;
pub mod migrations;
mod naming;
pub mod node;
pub mod spec;

pub use launch::{Started, launch, start};
