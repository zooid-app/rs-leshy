//! spec: openspec/changes/bootstrap-leshy/specs/detection-response/spec.md

use crate::trap::Trap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Forward,
    Decoy(Trap),
    Block,
}
