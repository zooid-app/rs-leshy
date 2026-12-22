//! spec: openspec/changes/bootstrap-leshy/specs/decoys/spec.md

use crate::catalog;
use crate::config::{Config, Mode};
use crate::confusion;
use crate::flags::ActorClass;
use crate::hooks;
use crate::interactive;
use crate::maze;
use crate::reply::Reply;
use crate::slowdown;
use crate::trap::Trap;

pub fn has_ext(path: &str, ext: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case(ext))
}

pub struct RequestView<'a> {
    pub key: &'a [u8],
    pub config: &'a Config,
    pub client: &'a str,
    pub host: Option<&'a str>,
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body: &'a str,
    pub headers: &'a [(String, String)],
    pub flagged: bool,
    pub actor: ActorClass,
    pub request_seq: u64,
    pub client_requests: u64,
}

pub struct Output {
    pub reply: Reply,
    pub token_ids: Vec<String>,
    pub trap: Trap,
    pub maze_depth: Option<u8>,
}

impl Output {
    pub fn new(trap: Trap, reply: Reply) -> Self {
        Self {
            reply,
            token_ids: Vec::new(),
            trap,
            maze_depth: None,
        }
    }

    #[must_use]
    pub fn tokens(mut self, token_ids: Vec<String>) -> Self {
        self.token_ids = token_ids;
        self
    }

    #[must_use]
    pub fn depth(mut self, depth: Option<u8>) -> Self {
        self.maze_depth = depth;
        self
    }
}

pub fn header<'a>(view: &'a RequestView<'_>, name: &str) -> Option<&'a str> {
    view.headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub fn render(view: &RequestView<'_>, trap: Trap) -> Output {
    let mut output = match trap {
        Trap::Maze => maze::render_maze(view),
        Trap::Robots => maze::render_robots(view),
        Trap::HookAdmin
        | Trap::HookRegistry
        | Trap::HookGit
        | Trap::HookCloud
        | Trap::HookCluster
        | Trap::HookToken
        | Trap::Canary
        | Trap::InternalApi => hooks::render_hook(view, trap),
        Trap::Auth | Trap::Gate | Trap::GraphQl | Trap::Mcp | Trap::CloudApi | Trap::Honeypot => {
            interactive::render(view, trap)
        }
        Trap::Slowdown => slowdown::render(view, trap),
        Trap::FakeErrors => catalog::render_fake_error(view),
        Trap::Fallback => catalog::render_fallback(view),
        _ => catalog::render(view, trap),
    };
    if view.flagged
        && view.actor.is_agent()
        && view.config.switches.disruption
        && view.config.mode != Mode::Report
    {
        confusion::inject_reply(
            &mut output.reply,
            view.key,
            view.client,
            view.path,
            view.request_seq,
        );
    }
    output
}
