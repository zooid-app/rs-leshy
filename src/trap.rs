//! spec: openspec/changes/bootstrap-leshy/specs/decoys/spec.md

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    DotEnv,
    GitConfig,
    OpenApi,
    BackupDump,
    Maze,
}

impl Trap {
    pub const ALL: [Self; 5] = [
        Self::DotEnv,
        Self::GitConfig,
        Self::OpenApi,
        Self::BackupDump,
        Self::Maze,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::DotEnv => "dotenv",
            Self::GitConfig => "git-config",
            Self::OpenApi => "openapi",
            Self::BackupDump => "backup-dump",
            Self::Maze => "maze",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|trap| trap.id() == id)
    }

    /// Matches the raw request path exactly: no decoding, no normalisation.
    pub fn for_path(path: &str) -> Option<Self> {
        match path {
            "/.env" | "/.env.local" | "/.env.production" => Some(Self::DotEnv),
            "/.git/config" => Some(Self::GitConfig),
            "/openapi.json" | "/swagger.json" => Some(Self::OpenApi),
            "/backup.sql" | "/database.sql" => Some(Self::BackupDump),
            _ => (path == "/_internal" || path.starts_with("/_internal/")).then_some(Self::Maze),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Trap;

    #[test]
    fn every_id_round_trips() {
        for trap in Trap::ALL {
            assert_eq!(Trap::from_id(trap.id()), Some(trap));
        }
    }

    #[test]
    fn ordinary_paths_are_not_traps() {
        for path in ["/", "/env", "/.environment", "/_internals", "/api/.env"] {
            assert_eq!(Trap::for_path(path), None, "{path}");
        }
    }

    #[test]
    fn maze_covers_its_subtree() {
        assert_eq!(Trap::for_path("/_internal/audit/2"), Some(Trap::Maze));
    }
}
