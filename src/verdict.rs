//! spec: openspec/changes/bootstrap-leshy/specs/detection-response/spec.md

use crate::config::Mode;
use crate::trap::Trap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Forward,
    Shadow,
    Decoy(Trap),
    Hook(Trap),
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Clean,
    Flagged,
    Isolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Ordinary,
    Reserved,
    DecoyHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamState {
    Found,
    NotFound,
}

#[derive(Debug, Clone, Copy)]
pub struct VerdictInput {
    pub mode: Mode,
    pub trap: Option<Trap>,
    pub client: ClientState,
    pub has_shadow: bool,
    pub route: RouteKind,
    pub upstream: UpstreamState,
}

pub fn decide(input: VerdictInput) -> Verdict {
    if input.mode == Mode::Report {
        return Verdict::Forward;
    }
    if input.mode == Mode::Block && input.client != ClientState::Clean {
        return Verdict::Block;
    }
    if input.route == RouteKind::DecoyHost {
        return Verdict::Decoy(input.trap.unwrap_or(Trap::Maze));
    }
    if input.client == ClientState::Isolated {
        if input.has_shadow {
            return Verdict::Shadow;
        }
        return Verdict::Decoy(input.trap.unwrap_or(Trap::Maze));
    }
    if input.client == ClientState::Flagged && input.has_shadow {
        return Verdict::Shadow;
    }
    if let Some(trap) = input.trap {
        if input.route == RouteKind::Reserved {
            return Verdict::Hook(trap);
        }
        let not_found = input.upstream == UpstreamState::NotFound;
        if not_found && trap.is_catch() {
            return Verdict::Decoy(trap);
        }
        if not_found && trap == Trap::ErrorLure {
            return Verdict::Decoy(trap);
        }
    }
    Verdict::Forward
}

#[cfg(test)]
mod tests {
    use super::{ClientState, RouteKind, UpstreamState, Verdict, VerdictInput, decide};
    use crate::config::Mode;
    use crate::trap::Trap;

    fn input(mode: Mode) -> VerdictInput {
        VerdictInput {
            mode,
            trap: None,
            client: ClientState::Clean,
            has_shadow: false,
            route: RouteKind::Ordinary,
            upstream: UpstreamState::Found,
        }
    }

    #[test]
    fn report_always_forwards() {
        let mut case = input(Mode::Report);
        case.trap = Some(Trap::DotEnv);
        case.upstream = UpstreamState::NotFound;
        assert_eq!(decide(case), Verdict::Forward);
    }

    #[test]
    fn decoy_only_replaces_a_404() {
        let mut case = input(Mode::Decoy);
        case.trap = Some(Trap::DotEnv);
        assert_eq!(decide(case), Verdict::Forward);
        case.upstream = UpstreamState::NotFound;
        assert_eq!(decide(case), Verdict::Decoy(Trap::DotEnv));
    }

    #[test]
    fn block_mode_blocks_flagged_clients() {
        let mut case = input(Mode::Block);
        case.client = ClientState::Flagged;
        assert_eq!(decide(case), Verdict::Block);
    }

    #[test]
    fn shadow_takes_flagged_clients_when_configured() {
        let mut case = input(Mode::Decoy);
        case.client = ClientState::Flagged;
        case.has_shadow = true;
        assert_eq!(decide(case), Verdict::Shadow);
    }

    #[test]
    fn isolate_hides_real_routes() {
        let mut case = input(Mode::Decoy);
        case.client = ClientState::Isolated;
        assert_eq!(decide(case), Verdict::Decoy(Trap::Maze));
    }

    #[test]
    fn reserved_paths_are_hooks() {
        let mut case = input(Mode::Decoy);
        case.trap = Some(Trap::Maze);
        case.route = RouteKind::Reserved;
        assert_eq!(decide(case), Verdict::Hook(Trap::Maze));
    }
}
