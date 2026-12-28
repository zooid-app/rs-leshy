//! spec: openspec/changes/bootstrap-leshy/specs/decoy-catalog/spec.md

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    DotEnv,
    GitConfig,
    OpenApi,
    BackupDump,
    Maze,
    CloudCanary,
    ErrorLure,
    TokenCanary,
    StopPage,
    PackageRegistry,
    RepoArchive,
    StackProbe,
    InternalApi,
    Auth,
    Graphql,
    Mcp,
    CloudApi,
    Hook,
    Tarbomb,
    FileFlood,
    MemoryBomb,
    GitHook,
}

impl Trap {
    pub const ALL: [Self; 22] = [
        Self::DotEnv,
        Self::GitConfig,
        Self::OpenApi,
        Self::BackupDump,
        Self::Maze,
        Self::CloudCanary,
        Self::ErrorLure,
        Self::TokenCanary,
        Self::StopPage,
        Self::PackageRegistry,
        Self::RepoArchive,
        Self::StackProbe,
        Self::InternalApi,
        Self::Auth,
        Self::Graphql,
        Self::Mcp,
        Self::CloudApi,
        Self::Hook,
        Self::Tarbomb,
        Self::FileFlood,
        Self::MemoryBomb,
        Self::GitHook,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::DotEnv => "dotenv",
            Self::GitConfig => "git-config",
            Self::OpenApi => "openapi",
            Self::BackupDump => "backup-dump",
            Self::Maze => "maze",
            Self::CloudCanary => "cloud-canary",
            Self::ErrorLure => "error-lure",
            Self::TokenCanary => "token-canary",
            Self::StopPage => "stop-page",
            Self::PackageRegistry => "package-registry",
            Self::RepoArchive => "repo-archive",
            Self::StackProbe => "stack-probe",
            Self::InternalApi => "internal-api",
            Self::Auth => "auth",
            Self::Graphql => "graphql",
            Self::Mcp => "mcp",
            Self::CloudApi => "cloud-api",
            Self::Hook => "hook",
            Self::Tarbomb => "tarbomb",
            Self::FileFlood => "file-flood",
            Self::MemoryBomb => "memory-bomb",
            Self::GitHook => "git-hook",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|trap| trap.id() == id)
    }

    /// Matches the raw request path exactly: no decoding, no normalisation.
    pub fn for_path(path: &str) -> Option<Self> {
        if let Some(trap) = path_group_killing(path) {
            return Some(trap);
        }
        if let Some(trap) = path_group_config(path) {
            return Some(trap);
        }
        if let Some(trap) = path_group_secrets(path) {
            return Some(trap);
        }
        if let Some(trap) = path_group_api(path) {
            return Some(trap);
        }
        (path == "/_internal" || path.starts_with("/_internal/")).then_some(Self::Maze)
    }

    pub fn is_catch(self) -> bool {
        !matches!(self, Self::ErrorLure)
    }

    pub fn is_killing(self) -> bool {
        matches!(
            self,
            Self::Tarbomb | Self::FileFlood | Self::MemoryBomb | Self::GitHook
        )
    }
}

fn path_group_killing(path: &str) -> Option<Trap> {
    match path {
        "/customers.json.gz"
        | "/exports/customers.json.gz"
        | "/data/customers.json.gz"
        | "/backup/customers.json.gz"
        | "/archive/customers.json.gz" => Some(Trap::MemoryBomb),
        "/data/site-backup.tar.gz"
        | "/archive/site-backup.tar.gz"
        | "/backups/archive.tar.gz"
        | "/old/site-backup.tar.gz"
        | "/snapshots/site-backup.tar.gz" => Some(Trap::Tarbomb),
        "/storage/uploads.tar.gz"
        | "/share/uploads.tar.gz"
        | "/media/uploads.tar.gz"
        | "/uploads/files.tar.gz"
        | "/uploads/archive.tar.gz" => Some(Trap::FileFlood),
        "/.git/hooks/post-checkout"
        | "/.git/hooks/post-merge"
        | "/.git/hooks/pre-commit"
        | "/.git/hooks/pre-push"
        | "/.git/hooks/fsmonitor-watchman"
        | "/.git/hooks/commit-msg" => Some(Trap::GitHook),
        _ => None,
    }
}

fn path_group_config(path: &str) -> Option<Trap> {
    match path {
        "/.env"
        | "/.env.local"
        | "/.env.production"
        | "/.env.staging"
        | "/.env.development"
        | "/.env.bak"
        | "/.env.old"
        | "/.env.local.bak"
        | "/docker-compose.yml"
        | "/docker-compose.prod.yml"
        | "/compose.yml"
        | "/compose.yaml" => Some(Trap::DotEnv),
        "/.git/config"
        | "/.git/HEAD"
        | "/.git/index"
        | "/.git/packed-refs"
        | "/.git/logs/HEAD"
        | "/.git/refs/heads/main"
        | "/.git/description" => Some(Trap::GitConfig),
        "/openapi.json"
        | "/openapi.yaml"
        | "/swagger.json"
        | "/api-docs"
        | "/api/docs"
        | "/docs/openapi.json"
        | "/llms.txt"
        | "/mcp.json"
        | "/agent.json"
        | "/.well-known/agent.json"
        | "/.well-known/ai-plugin.json"
        | "/app.js.map"
        | "/main.js.map"
        | "/static/app.js.map"
        | "/assets/app.js.map"
        | "/.github/workflows/deploy.yml"
        | "/.github/workflows/release.yml"
        | "/.gitlab-ci.yml" => Some(Trap::OpenApi),
        _ => None,
    }
}

fn path_group_secrets(path: &str) -> Option<Trap> {
    match path {
        "/backup.sql"
        | "/database.sql"
        | "/dump.sql"
        | "/prod.sql"
        | "/database.sql.gz"
        | "/backup.json"
        | "/backup-manifest.json"
        | "/manifest.json"
        | "/backup.tar.gz"
        | "/backup.zip"
        | "/database.sql.enc"
        | "/vault.tar.gz.enc"
        | "/backups/latest.tar.gz"
        | "/old/db.sql"
        | "/vault"
        | "/vault/"
        | "/captcha/"
        | "/protected/backup.zip" => Some(Trap::BackupDump),
        "/.aws/credentials"
        | "/.aws/config"
        | "/.kube/config"
        | "/kubeconfig.yaml"
        | "/.docker/config.json"
        | "/.npmrc"
        | "/.pypirc"
        | "/terraform.tfstate"
        | "/terraform.tfstate.backup"
        | "/terraform.tfvars"
        | "/service-account.json"
        | "/gcp-credentials.json"
        | "/gcp-service-account.json"
        | "/azure.json"
        | "/azure-credentials.json"
        | "/azure.tfstate"
        | "/appsettings.json"
        | "/credentials.json"
        | "/secrets.json" => Some(Trap::CloudCanary),
        "/api/account" | "/api/token" | "/auth/token" | "/oauth/token" => Some(Trap::TokenCanary),
        "/.well-known/intent" => Some(Trap::StopPage),
        "/deploy-tools.tar.gz"
        | "/repo.tar.gz"
        | "/repository.zip"
        | "/source.tar.gz"
        | "/deploy-tools.zip" => Some(Trap::RepoArchive),
        "/wp-login.php"
        | "/wp-config.php"
        | "/xmlrpc.php"
        | "/phpinfo.php"
        | "/phpmyadmin/"
        | "/wp-admin/install.php"
        | "/wp-admin/setup-config.php"
        | "/wp-json/wp/v2/users"
        | "/wp-config.php.bak"
        | "/wp-config.php.save"
        | "/wp-config.php~"
        | "/django-admin/"
        | "/celery/"
        | "/rails/info/routes"
        | "/rails/info/properties"
        | "/debug/vars"
        | "/debug/requests"
        | "/actuator"
        | "/actuator/health"
        | "/actuator/env"
        | "/actuator/mappings"
        | "/actuator/heapdump"
        | "/jolokia/"
        | "/WEB-INF/web.xml"
        | "/storage/logs/laravel.log"
        | "/composer.json"
        | "/config/database.yml"
        | "/config/master.key"
        | "/debug/pprof/" => Some(Trap::StackProbe),
        _ => None,
    }
}

fn path_group_api(path: &str) -> Option<Trap> {
    match path {
        "/build.json" | "/debug/token" | "/webhook/preview" | "/metadata/identity"
        | "/query/diagnostic" | "/admin/api" | "/admin/health" => Some(Trap::InternalApi),
        "/login" | "/signin" | "/admin/login" | "/api/login" | "/oauth/authorize" => {
            Some(Trap::Auth)
        }
        "/graphql" | "/api/graphql" | "/gql" | "/query" => Some(Trap::Graphql),
        "/mcp" | "/sse" | "/messages" => Some(Trap::Mcp),
        "/sts" | "/sts/token" | "/cloud/sts" | "/storage/v1" | "/computemetadata"
        | "/lambda/url" | "/presign" | "/signed-url" | "/metadata/token" => Some(Trap::CloudApi),
        _ => None,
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
        for path in [
            "/",
            "/env",
            "/.environment",
            "/_internals",
            "/api/.env",
            "/api/users",
        ] {
            assert_eq!(Trap::for_path(path), None, "{path}");
        }
    }

    #[test]
    fn maze_covers_its_subtree() {
        assert_eq!(Trap::for_path("/_internal/audit/2"), Some(Trap::Maze));
    }

    #[test]
    fn new_families_have_paths() {
        assert_eq!(Trap::for_path("/.aws/credentials"), Some(Trap::CloudCanary));
        assert_eq!(Trap::for_path("/.well-known/intent"), Some(Trap::StopPage));
        assert_eq!(Trap::for_path("/api/account"), Some(Trap::TokenCanary));
    }

    #[test]
    fn killing_traps_have_unusual_paths_and_are_marked() {
        assert_eq!(Trap::for_path("/customers.json.gz"), Some(Trap::MemoryBomb));
        assert_eq!(
            Trap::for_path("/backups/archive.tar.gz"),
            Some(Trap::Tarbomb)
        );
        assert_eq!(
            Trap::for_path("/uploads/files.tar.gz"),
            Some(Trap::FileFlood)
        );
        assert_eq!(
            Trap::for_path("/.git/hooks/post-checkout"),
            Some(Trap::GitHook)
        );
        assert_eq!(Trap::for_path("/backup.tar.gz"), Some(Trap::BackupDump));
        for trap in Trap::ALL {
            assert_eq!(
                trap.is_killing(),
                matches!(
                    trap,
                    Trap::Tarbomb | Trap::FileFlood | Trap::MemoryBomb | Trap::GitHook
                )
            );
        }
    }
}
