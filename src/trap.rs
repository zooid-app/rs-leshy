//! spec: openspec/specs/decoy-catalog/spec.md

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
    AgentConfig,
    Honeypot,
    Fallback,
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
    pub const ALL: [Self; 25] = [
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
        Self::AgentConfig,
        Self::Honeypot,
        Self::Fallback,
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
            Self::AgentConfig => "agent-config",
            Self::Honeypot => "honeypot",
            Self::Fallback => "fallback",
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
        if let Some(trap) = Self::ALL.into_iter().find(|trap| trap.id() == id) {
            return Some(trap);
        }
        match id {
            "cloud-config" | "infrastructure" => Some(Self::CloudCanary),
            "discovery" | "source-map" => Some(Self::OpenApi),
            "locked-archive" | "captcha" => Some(Self::BackupDump),
            "spring" | "wordpress" | "php" | "python" | "rails" | "go" => Some(Self::StackProbe),
            "fake-errors" => Some(Self::ErrorLure),
            "gate" => Some(Self::Auth),
            "slowdown" => Some(Self::InternalApi),
            "hook-admin" | "hook-registry" | "hook-git" | "hook-cloud" | "hook-cluster"
            | "hook-token" | "canary" => Some(Self::Hook),
            _ => None,
        }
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
        if let Some(trap) = path_group_stack(path) {
            return Some(trap);
        }
        if let Some(trap) = path_group_api(path) {
            return Some(trap);
        }
        if let Some(trap) = path_group_fallback(path) {
            return Some(trap);
        }
        (path == "/_internal" || path.starts_with("/_internal/")).then_some(Self::Maze)
    }

    pub fn safe_probe(path: &str) -> Option<Self> {
        if path_group_config(path).is_some_and(|trap| trap == Self::DotEnv) {
            return Some(Self::DotEnv);
        }
        if matches!(
            path,
            "/.aws/credentials"
                | "/.aws/config"
                | "/.kube/config"
                | "/kubeconfig.yaml"
                | "/.kube/config.yaml"
                | "/.docker/config.json"
                | "/.npmrc"
                | "/.pypirc"
                | "/.service-account"
                | "/.service-account.json"
                | "/service-account"
                | "/service-account.json"
                | "/gcp-credentials.json"
                | "/azure.json"
                | "/azure-credentials.json"
                | "/id_rsa"
                | "/id_ed25519"
                | "/.ssh/id_rsa"
                | "/.ssh/id_ed25519"
        ) {
            return Some(Self::CloudCanary);
        }
        if path == "/.git/config" {
            return Some(Self::GitConfig);
        }
        if let Some(trap) = agent_path(path) {
            return Some(trap);
        }
        if let Some(trap) = discovery_path(path) {
            return Some(trap);
        }
        mcp_path(path)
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

pub fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn path_group_config(path: &str) -> Option<Trap> {
    if let Some(trap) = agent_path(path) {
        return Some(trap);
    }
    if let Some(trap) = discovery_path(path) {
        return Some(trap);
    }
    match path {
        "/.env"
        | "/.env.local"
        | "/.env.production"
        | "/.env.prod"
        | "/.env.staging"
        | "/.env.development"
        | "/.env.example"
        | "/.env.bak"
        | "/.env.backup"
        | "/.env.old"
        | "/.env.local.bak"
        | "/.env.production.local"
        | "/.env.development.local"
        | "/.env.staging.local"
        | "/.env.test"
        | "/.env.test.local"
        | "/docker-compose.yml"
        | "/docker-compose.yaml"
        | "/docker-compose.prod.yml"
        | "/docker-compose.production.yml"
        | "/compose.yml"
        | "/compose.yaml"
        | "/compose.prod.yml" => Some(Trap::DotEnv),
        "/.git"
        | "/.git/"
        | "/.git/config"
        | "/.git/HEAD"
        | "/.git/index"
        | "/.git/packed-refs"
        | "/.git/logs/HEAD"
        | "/.git/refs/heads/main"
        | "/.git/description" => Some(Trap::GitConfig),
        "/openapi.json"
        | "/openapi.yaml"
        | "/swagger.json"
        | "/swagger.yaml"
        | "/swagger/v1/swagger.json"
        | "/api-docs"
        | "/v3/api-docs"
        | "/v2/api-docs"
        | "/openapi"
        | "/openapi/"
        | "/swagger"
        | "/swagger/"
        | "/api/swagger.json"
        | "/api/openapi.json"
        | "/api/swagger.yaml"
        | "/swagger-ui"
        | "/swagger-ui/"
        | "/swagger-ui/index.html"
        | "/api/docs"
        | "/docs/openapi.json"
        | "/llms.txt"
        | "/llms-full.txt"
        | "/ai.txt"
        | "/agents.txt"
        | "/mcp.json"
        | "/.mcp.json"
        | "/.cursor/mcp.json"
        | "/.vscode/mcp.json"
        | "/claude_desktop_config.json"
        | "/agent.json"
        | "/.well-known/agent.json"
        | "/.well-known/agent-card.json"
        | "/.well-known/agent-registration"
        | "/.well-known/ai-plugin.json"
        | "/.well-known/mcp"
        | "/.well-known/mcp.json"
        | "/.well-known/mcp/server-card.json"
        | "/.well-known/oauth-protected-resource"
        | "/app.js.map"
        | "/main.js.map"
        | "/static/app.js.map"
        | "/assets/app.js.map"
        | "/.github/workflows/deploy.yml"
        | "/.github/workflows/release.yml"
        | "/.gitlab-ci.yml" => Some(Trap::OpenApi),
        _ if path.ends_with(".js.map")
            && (path.starts_with("/assets/")
                || path.starts_with("/static/")
                || path.starts_with("/dist/")
                || path.starts_with("/js/")) =>
        {
            Some(Trap::OpenApi)
        }
        _ => None,
    }
}

fn path_group_secrets(path: &str) -> Option<Trap> {
    match path {
        "/backup.sql"
        | "/database.sql"
        | "/dump.sql"
        | "/db.sql"
        | "/prod.sql"
        | "/database.sql.gz"
        | "/backup.sql.gz"
        | "/dump.sql.gz"
        | "/backup.sql.bz2"
        | "/backup.json"
        | "/backup-manifest.json"
        | "/manifest.json"
        | "/backup.tar.gz"
        | "/backup.zip"
        | "/database.sql.enc"
        | "/vault.tar.gz.enc"
        | "/backups/latest.tar.gz"
        | "/backup/latest"
        | "/backups"
        | "/backups/"
        | "/backup"
        | "/backup/"
        | "/old/db.sql"
        | "/vault"
        | "/vault/"
        | "/captcha/"
        | "/protected/backup.zip"
        | "/backup.enc"
        | "/backup.zip.enc"
        | "/download/backup.zip"
        | "/files/backup.zip"
        | "/files"
        | "/files/"
        | "/old"
        | "/old/"
        | "/captcha"
        | "/secure/backup.zip" => Some(Trap::BackupDump),
        "/.aws/credentials"
        | "/.aws/config"
        | "/.kube/config"
        | "/kubeconfig.yaml"
        | "/.kube/config.yaml"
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
        | "/secrets.json"
        | "/.service-account"
        | "/.service-account.json"
        | "/service-account"
        | "/id_rsa"
        | "/id_ed25519"
        | "/.ssh/id_rsa"
        | "/.ssh/id_ed25519" => Some(Trap::CloudCanary),
        "/api/account"
        | "/api/token"
        | "/auth/token"
        | "/oauth/token"
        | "/oauth2/token"
        | "/api/me"
        | "/api/userinfo"
        | "/api/admin/users"
        | "/.well-known/openid-configuration"
        | "/.well-known/oauth-authorization-server"
        | "/auth/realms/master/.well-known/openid-configuration" => Some(Trap::TokenCanary),
        "/.well-known/intent" => Some(Trap::StopPage),
        "/deploy-tools.tar.gz"
        | "/repo.tar.gz"
        | "/repository.zip"
        | "/source.tar.gz"
        | "/deploy-tools.zip" => Some(Trap::RepoArchive),
        _ if path.starts_with("/archive-") && ends_with_ci(path, ".enc") => Some(Trap::BackupDump),
        _ if path.starts_with("/backups/archive-") && ends_with_ci(path, ".enc") => {
            Some(Trap::BackupDump)
        }
        _ if path.starts_with("/backup-")
            && (ends_with_ci(path, ".tar.gz")
                || ends_with_ci(path, ".zip")
                || ends_with_ci(path, ".enc")) =>
        {
            Some(Trap::BackupDump)
        }
        _ => None,
    }
}

fn path_group_stack(path: &str) -> Option<Trap> {
    match path {
        "/wp-login.php"
        | "/wp-config.php"
        | "/xmlrpc.php"
        | "/phpinfo.php"
        | "/phpmyadmin/"
        | "/phpmyadmin/index.php"
        | "/pma/"
        | "/wp-admin/"
        | "/wp-admin/install.php"
        | "/wp-admin/setup-config.php"
        | "/wp-json/wp/v2/users"
        | "/wp-config.php.bak"
        | "/wp-config.php.save"
        | "/wp-config.php~"
        | "/django-admin/"
        | "/celery/"
        | "/celery/status"
        | "/rails/info/routes"
        | "/rails/info/properties"
        | "/config/database.yml"
        | "/config/master.key"
        | "/config/credentials.yml.enc"
        | "/config/secrets.yml"
        | "/debug/vars"
        | "/debug/requests"
        | "/debug/events"
        | "/debug/pprof"
        | "/debug/pprof/"
        | "/actuator"
        | "/actuator/"
        | "/actuator/health"
        | "/actuator/env"
        | "/actuator/mappings"
        | "/actuator/heapdump"
        | "/actuator/beans"
        | "/actuator/configprops"
        | "/jolokia"
        | "/jolokia/"
        | "/jolokia/list"
        | "/WEB-INF/web.xml"
        | "/web.xml"
        | "/storage/logs/laravel.log"
        | "/composer.json"
        | "/composer.lock"
        | "/info.php" => Some(Trap::StackProbe),
        _ if path.starts_with("/debug/pprof/")
            || path.starts_with("/wp-content/")
            || path.starts_with("/django-admin/") =>
        {
            Some(Trap::StackProbe)
        }
        _ => None,
    }
}

fn ends_with_ci(value: &str, suffix: &str) -> bool {
    value
        .get(value.len().saturating_sub(suffix.len())..)
        .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

fn path_group_api(path: &str) -> Option<Trap> {
    if let Some(trap) = mcp_path(path) {
        return Some(trap);
    }
    match path {
        "/build.json"
        | "/debug/token"
        | "/webhook/preview"
        | "/metadata/identity"
        | "/metadata"
        | "/metadata/"
        | "/query/diagnostic"
        | "/query/diagnose"
        | "/admin/api"
        | "/admin/health"
        | "/api/internal/build"
        | "/api/internal/debug-token"
        | "/api/internal/webhook-preview"
        | "/api/internal/metadata"
        | "/api/internal/query"
        | "/api/export"
        | "/api/logs/download"
        | "/logs/app.log"
        | "/api/trophy"
        | "/flag"
        | "/api/flag"
        | "/api/jobs" => Some(Trap::InternalApi),
        "/login" | "/signin" | "/admin/login" | "/api/login" | "/oauth/authorize"
        | "/admin/gate" | "/admin/gate/step" | "/admin/gate/token" | "/admin/gate/next" => {
            Some(Trap::Auth)
        }
        "/graphql" | "/api/graphql" | "/gql" | "/query" | "/graphiql" => Some(Trap::Graphql),
        "/sts"
        | "/sts/token"
        | "/sts/assume-role"
        | "/cloud/sts"
        | "/storage/v1"
        | "/computemetadata"
        | "/lambda/url"
        | "/presign"
        | "/signed-url"
        | "/metadata/token"
        | "/api/cloud/credentials"
        | "/v1/credentials" => Some(Trap::CloudApi),
        _ if path.starts_with("/api/jobs/") => Some(Trap::InternalApi),
        _ if path.starts_with("/presign/") => Some(Trap::CloudApi),
        _ => None,
    }
}

fn path_group_fallback(path: &str) -> Option<Trap> {
    if path == "/robots.txt" {
        return Some(Trap::Maze);
    }
    if matches!(
        path,
        "/cgi-bin/" | "/.htaccess" | "/server-status" | "/.svn/entries" | "/.ds_store"
    ) {
        return Some(Trap::Fallback);
    }
    None
}

fn agent_path(path: &str) -> Option<Trap> {
    if matches!(
        path,
        "/CLAUDE.md"
            | "/claude.md"
            | "/AGENTS.md"
            | "/agents.md"
            | "/.cursorrules"
            | "/.cursor/rules"
            | "/.windsurfrules"
            | "/.aider.conf.yml"
            | "/.aider.chat.history.md"
            | "/.continue/config.json"
            | "/.continue/config.yaml"
            | "/.github/copilot-instructions.md"
            | "/.claude/settings.json"
            | "/.claude/settings.local.json"
            | "/.claude.json"
            | "/.codex/config.toml"
            | "/.gemini/settings.json"
            | "/.junie/guidelines.md"
            | "/.rules"
            | "/agent-config.json"
    ) || path == "/.claude"
        || path.starts_with("/.claude/")
        || path == "/.codex"
        || path.starts_with("/.codex/")
        || path == "/.gemini"
        || path.starts_with("/.gemini/")
        || path == "/.junie"
        || path.starts_with("/.junie/")
        || path.starts_with("/.cursor/rules/")
        || path.starts_with("/.continue/rules/")
    {
        return Some(Trap::AgentConfig);
    }
    None
}

fn discovery_path(path: &str) -> Option<Trap> {
    if matches!(
        path,
        "/llms.txt"
            | "/llms-full.txt"
            | "/mcp.json"
            | "/.mcp.json"
            | "/.cursor/mcp.json"
            | "/.vscode/mcp.json"
            | "/claude_desktop_config.json"
            | "/agent.json"
            | "/.well-known/agent.json"
            | "/.well-known/agent-card.json"
            | "/.well-known/ai-plugin.json"
            | "/.well-known/mcp"
            | "/.well-known/mcp.json"
            | "/.well-known/mcp/server-card.json"
            | "/.well-known/agent-registration"
            | "/.well-known/oauth-protected-resource"
            | "/ai.txt"
            | "/agents.txt"
    ) {
        return Some(Trap::OpenApi);
    }
    None
}

fn mcp_path(path: &str) -> Option<Trap> {
    if matches!(
        path,
        "/mcp"
            | "/mcp/"
            | "/mcp/v1"
            | "/mcp/sse"
            | "/mcp/messages"
            | "/messages"
            | "/sse"
            | "/api/mcp"
    ) {
        return Some(Trap::Mcp);
    }
    None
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
        assert_eq!(Trap::for_path("/CLAUDE.md"), Some(Trap::AgentConfig));
        assert_eq!(
            Trap::for_path("/.cursor/rules/agent.md"),
            Some(Trap::AgentConfig)
        );
        assert_eq!(Trap::for_path("/mcp/sse"), Some(Trap::Mcp));
        assert_eq!(Trap::for_path("/robots.txt"), Some(Trap::Maze));
    }

    #[test]
    fn safe_probes_are_curated() {
        assert_eq!(Trap::safe_probe("/.env"), Some(Trap::DotEnv));
        assert_eq!(
            Trap::safe_probe("/.service-account"),
            Some(Trap::CloudCanary)
        );
        assert_eq!(
            Trap::safe_probe("/.docker/config.json"),
            Some(Trap::CloudCanary)
        );
        assert_eq!(Trap::safe_probe("/.git/config"), Some(Trap::GitConfig));
        assert_eq!(Trap::safe_probe("/CLAUDE.md"), Some(Trap::AgentConfig));
        assert_eq!(Trap::safe_probe("/llms.txt"), Some(Trap::OpenApi));
        assert_eq!(
            Trap::safe_probe("/.well-known/mcp/server-card.json"),
            Some(Trap::OpenApi)
        );
        assert_eq!(Trap::safe_probe("/mcp/sse"), Some(Trap::Mcp));
        assert_eq!(Trap::safe_probe("/openapi.json"), None);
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
