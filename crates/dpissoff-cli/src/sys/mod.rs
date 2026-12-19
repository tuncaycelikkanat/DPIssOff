//! Linux syscall/procfs adapters implemented strictly under `#![forbid(unsafe_code)]`
//! (`docs/REPOSITORY_STRUCTURE.md` §4, `ADR-V2-001`).

pub mod pidfd;
pub mod sock_diag;
pub mod sockopt;
