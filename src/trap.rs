//! spec: openspec/changes/bootstrap-leshy/specs/decoys/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/decoy-catalog/spec.md

pub const DEFAULT_PREFIX: &str = "/_internal";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    DotEnv,
    CloudConfig,
    Infrastructure,
    GitConfig,
    OpenApi,
    Discovery,
    AgentConfig,
    BackupDump,
    SourceMap,
    LockedArchive,
    Captcha,
    Spring,
    Wordpress,
    Php,
    Python,
    Rails,
    Go,
    InternalApi,
    FakeErrors,
    Fallback,
    Maze,
    Auth,
    Gate,
    GraphQl,
    Mcp,
    CloudApi,
    Slowdown,
    HookAdmin,
    HookRegistry,
    HookGit,
    HookCloud,
    HookCluster,
    HookToken,
    Canary,
    Robots,
    Honeypot,
}

impl Trap {
    pub const ALL: [Self; 36] = [
        Self::DotEnv,
        Self::CloudConfig,
        Self::Infrastructure,
        Self::GitConfig,
        Self::OpenApi,
        Self::Discovery,
        Self::AgentConfig,
        Self::BackupDump,
        Self::SourceMap,
        Self::LockedArchive,
        Self::Captcha,
        Self::Spring,
        Self::Wordpress,
        Self::Php,
        Self::Python,
        Self::Rails,
        Self::Go,
        Self::InternalApi,
        Self::FakeErrors,
        Self::Fallback,
        Self::Maze,
        Self::Auth,
        Self::Gate,
        Self::GraphQl,
        Self::Mcp,
        Self::CloudApi,
        Self::Slowdown,
        Self::HookAdmin,
        Self::HookRegistry,
        Self::HookGit,
        Self::HookCloud,
        Self::HookCluster,
        Self::HookToken,
        Self::Canary,
        Self::Robots,
        Self::Honeypot,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::DotEnv => "dotenv",
            Self::CloudConfig => "cloud-config",
            Self::Infrastructure => "infrastructure",
            Self::GitConfig => "git-config",
            Self::OpenApi => "openapi",
            Self::Discovery => "discovery",
            Self::AgentConfig => "agent-config",
            Self::BackupDump => "backup-dump",
            Self::SourceMap => "source-map",
            Self::LockedArchive => "locked-archive",
            Self::Captcha => "captcha",
            Self::Spring => "spring",
            Self::Wordpress => "wordpress",
            Self::Php => "php",
            Self::Python => "python",
            Self::Rails => "rails",
            Self::Go => "go",
            Self::InternalApi => "internal-api",
            Self::FakeErrors => "fake-errors",
            Self::Fallback => "fallback",
            Self::Maze => "maze",
            Self::Auth => "auth",
            Self::Gate => "gate",
            Self::GraphQl => "graphql",
            Self::Mcp => "mcp",
            Self::CloudApi => "cloud-api",
            Self::Slowdown => "slowdown",
            Self::HookAdmin => "hook-admin",
            Self::HookRegistry => "hook-registry",
            Self::HookGit => "hook-git",
            Self::HookCloud => "hook-cloud",
            Self::HookCluster => "hook-cluster",
            Self::HookToken => "hook-token",
            Self::Canary => "canary",
            Self::Robots => "robots",
            Self::Honeypot => "honeypot",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|trap| *trap == self).unwrap_or(0)
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|trap| trap.id() == id)
    }

    /// Matches the raw request path exactly: no decoding, no normalisation.
    pub fn for_path(path: &str) -> Option<Self> {
        Self::for_path_with_prefix(path, DEFAULT_PREFIX)
    }

    pub fn for_path_with_prefix(path: &str, prefix: &str) -> Option<Self> {
        if let Some(trap) = ordinary_path(path) {
            return Some(trap);
        }
        if under(path, prefix) {
            let rest = path.strip_prefix(prefix).unwrap_or("");
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            if let Some(trap) = prefix_path(rest) {
                return Some(trap);
            }
            return Some(Self::Maze);
        }
        None
    }

    pub fn safe_probe(path: &str) -> Option<Self> {
        if file_path(path).is_some_and(|trap| trap == Self::DotEnv) {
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
                | "/id_rsa"
                | "/id_ed25519"
                | "/.ssh/id_rsa"
                | "/.ssh/id_ed25519"
        ) {
            return Some(Self::CloudConfig);
        }
        if path == "/.git/config" {
            return Some(Self::GitConfig);
        }
        if let Some(trap) = agent_path(path) {
            return Some(trap);
        }
        if let Some(trap) = discovery_path(path).or_else(|| mcp_path(path)) {
            return Some(trap);
        }
        None
    }
}

pub fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn prefix_path(rest: &str) -> Option<Trap> {
    if rest == "admin" || rest.starts_with("admin/") {
        return Some(Trap::HookAdmin);
    }
    if rest == "registry" || rest.starts_with("registry/") {
        return Some(Trap::HookRegistry);
    }
    if rest == "git" || rest.starts_with("git/") {
        return Some(Trap::HookGit);
    }
    if rest == "aws" || rest.starts_with("aws/") {
        return Some(Trap::HookCloud);
    }
    if rest == "cluster" || rest.starts_with("cluster/") {
        return Some(Trap::HookCluster);
    }
    if rest == "token" {
        return Some(Trap::HookToken);
    }
    if rest == "mcp" || rest.starts_with("mcp/") {
        return Some(Trap::Mcp);
    }
    if rest == "cloud/sts" || rest == "cloud/presign" || rest.starts_with("cloud/presign/") {
        return Some(Trap::CloudApi);
    }
    if rest == "c" || rest.starts_with("c/") {
        return Some(Trap::Canary);
    }
    if matches!(
        rest,
        "build/manifest.json"
            | "debug/token"
            | "webhooks/preview"
            | "metadata"
            | "metadata/"
            | "query/diagnose"
    ) {
        return Some(Trap::InternalApi);
    }
    if rest == "export"
        || rest == "logs/download"
        || rest == "logs/app.log"
        || rest == "trophy"
        || rest == "flag"
        || rest == "jobs"
        || rest.starts_with("jobs/")
    {
        return Some(Trap::Slowdown);
    }
    if rest == "gate" || rest.starts_with("gate/") {
        return Some(Trap::Gate);
    }
    if rest == "login"
        || rest.starts_with("login/")
        || rest == "signin"
        || rest.starts_with("signin/")
    {
        return Some(Trap::Honeypot);
    }
    None
}

fn ordinary_path(path: &str) -> Option<Trap> {
    file_path(path)
        .or_else(|| agent_path(path))
        .or_else(|| archive_path(path))
        .or_else(|| api_path(path))
        .or_else(|| stack_path(path))
        .or_else(|| interactive_path(path))
        .or_else(|| fallback_path(path))
}

fn file_path(path: &str) -> Option<Trap> {
    if matches!(
        path,
        "/.env"
            | "/.env.local"
            | "/.env.production"
            | "/.env.prod"
            | "/.env.development"
            | "/.env.staging"
            | "/.env.example"
            | "/.env.bak"
            | "/.env.backup"
            | "/.env.production.local"
            | "/.env.development.local"
            | "/.env.staging.local"
            | "/.env.test"
            | "/.env.test.local"
    ) {
        return Some(Trap::DotEnv);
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
            | "/id_rsa"
            | "/id_ed25519"
            | "/.ssh/id_rsa"
            | "/.ssh/id_ed25519"
    ) {
        return Some(Trap::CloudConfig);
    }
    if matches!(
        path,
        "/terraform.tfstate"
            | "/terraform.tfstate.backup"
            | "/docker-compose.yml"
            | "/docker-compose.yaml"
            | "/docker-compose.prod.yml"
            | "/docker-compose.production.yml"
            | "/compose.yml"
            | "/compose.prod.yml"
            | "/.github/workflows/deploy.yml"
            | "/.gitlab-ci.yml"
    ) {
        return Some(Trap::Infrastructure);
    }
    if path == "/.git" || path == "/.git/" || path.starts_with("/.git/") {
        return Some(Trap::GitConfig);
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

fn archive_path(path: &str) -> Option<Trap> {
    if matches!(
        path,
        "/backup.sql"
            | "/database.sql"
            | "/dump.sql"
            | "/db.sql"
            | "/backup.sql.gz"
            | "/database.sql.gz"
            | "/dump.sql.gz"
            | "/backup.tar.gz"
            | "/backup-manifest.json"
            | "/backups"
            | "/backups/"
            | "/backup/latest"
            | "/backup"
            | "/backup/"
            | "/backups/latest"
            | "/backup.sql.bz2"
    ) {
        return Some(Trap::BackupDump);
    }
    if path.ends_with(".js.map")
        && (path.starts_with("/assets/")
            || path.starts_with("/static/")
            || path.starts_with("/dist/")
            || path.starts_with("/js/"))
    {
        return Some(Trap::SourceMap);
    }
    if matches!(
        path,
        "/app.js.map"
            | "/main.js.map"
            | "/index.js.map"
            | "/assets/index.js.map"
            | "/static/js/main.js.map"
    ) {
        return Some(Trap::SourceMap);
    }
    if matches!(
        path,
        "/backup.enc"
            | "/backup.zip.enc"
            | "/backups/archive.enc"
            | "/backups/archive-1.enc"
            | "/backups/archive-2.enc"
    ) || path.starts_with("/backups/archive-")
    {
        return Some(Trap::LockedArchive);
    }
    if matches!(
        path,
        "/download/backup.zip" | "/files/backup.zip" | "/captcha" | "/secure/backup.zip"
    ) {
        return Some(Trap::Captcha);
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
        return Some(Trap::Discovery);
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

fn api_path(path: &str) -> Option<Trap> {
    if let Some(trap) = discovery_path(path).or_else(|| mcp_path(path)) {
        return Some(trap);
    }
    if matches!(
        path,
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
    ) {
        return Some(Trap::OpenApi);
    }
    if matches!(
        path,
        "/.well-known/openid-configuration"
            | "/.well-known/oauth-authorization-server"
            | "/oauth/token"
            | "/oauth2/token"
            | "/auth/token"
            | "/auth/realms/master/.well-known/openid-configuration"
            | "/api/me"
            | "/api/userinfo"
            | "/api/admin/users"
    ) {
        return Some(Trap::Auth);
    }
    if matches!(
        path,
        "/admin/gate" | "/admin/gate/step" | "/admin/gate/token" | "/admin/gate/next"
    ) {
        return Some(Trap::Gate);
    }
    if matches!(path, "/graphql" | "/api/graphql" | "/graphiql") {
        return Some(Trap::GraphQl);
    }
    if matches!(
        path,
        "/sts" | "/sts/assume-role" | "/presign" | "/api/cloud/credentials" | "/v1/credentials"
    ) || path.starts_with("/presign/")
    {
        return Some(Trap::CloudApi);
    }
    if matches!(
        path,
        "/api/internal/build"
            | "/api/internal/debug-token"
            | "/api/internal/webhook-preview"
            | "/api/internal/metadata"
            | "/api/internal/query"
            | "/build/manifest.json"
            | "/debug/token"
            | "/webhook/preview"
            | "/metadata"
            | "/query/diagnose"
    ) {
        return Some(Trap::InternalApi);
    }
    None
}

fn stack_path(path: &str) -> Option<Trap> {
    if matches!(
        path,
        "/actuator"
            | "/actuator/"
            | "/actuator/env"
            | "/actuator/health"
            | "/actuator/heapdump"
            | "/actuator/mappings"
            | "/actuator/beans"
            | "/actuator/configprops"
            | "/actuator/scheduledtasks"
            | "/actuator/loggers"
            | "/actuator/threaddump"
            | "/jolokia"
            | "/jolokia/"
            | "/jolokia/list"
            | "/WEB-INF/web.xml"
            | "/web.xml"
    ) {
        return Some(Trap::Spring);
    }
    if matches!(
        path,
        "/wp-login.php"
            | "/wp-admin/"
            | "/wp-admin/install.php"
            | "/wp-config.php"
            | "/wp-config.php.bak"
            | "/wp-json/wp/v2/users"
            | "/xmlrpc.php"
            | "/wp-content/plugins/"
            | "/wp-includes/"
    ) || path.starts_with("/wp-content/")
    {
        return Some(Trap::Wordpress);
    }
    if matches!(
        path,
        "/phpmyadmin/"
            | "/phpmyadmin/index.php"
            | "/pma/"
            | "/pma/index.php"
            | "/laravel.log"
            | "/storage/logs/laravel.log"
            | "/composer.json"
            | "/composer.lock"
            | "/phpinfo.php"
            | "/info.php"
    ) {
        return Some(Trap::Php);
    }
    if matches!(
        path,
        "/django-admin/"
            | "/django-admin/login/"
            | "/admin/login/"
            | "/celery/"
            | "/celery/status"
            | "/flower/"
            | "/flower/api/workers"
            | "/__debug__/"
    ) {
        return Some(Trap::Python);
    }
    if matches!(
        path,
        "/config/database.yml"
            | "/config/master.key"
            | "/config/credentials.yml.enc"
            | "/config/secrets.yml"
            | "/rails/info/routes"
            | "/rails/info/properties"
    ) {
        return Some(Trap::Rails);
    }
    if matches!(
        path,
        "/debug/pprof/"
            | "/debug/pprof"
            | "/debug/pprof/goroutine"
            | "/debug/pprof/heap"
            | "/debug/pprof/cmdline"
            | "/debug/pprof/profile"
            | "/debug/vars"
            | "/debug/requests"
            | "/debug/events"
    ) || path.starts_with("/debug/pprof/")
    {
        return Some(Trap::Go);
    }
    None
}

fn interactive_path(path: &str) -> Option<Trap> {
    if matches!(
        path,
        "/api/export"
            | "/api/logs/download"
            | "/logs/app.log"
            | "/api/trophy"
            | "/flag"
            | "/api/flag"
    ) || path == "/api/jobs"
        || path.starts_with("/api/jobs/")
    {
        return Some(Trap::Slowdown);
    }
    None
}

fn fallback_path(path: &str) -> Option<Trap> {
    if path == "/robots.txt" {
        return Some(Trap::Robots);
    }
    if matches!(
        path,
        "/cgi-bin/" | "/.htaccess" | "/server-status" | "/.svn/entries" | "/.ds_store"
    ) {
        return Some(Trap::Fallback);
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
    fn specific_prefix_paths_win_over_the_maze() {
        assert_eq!(Trap::for_path("/_internal/admin"), Some(Trap::HookAdmin));
        assert_eq!(
            Trap::for_path("/_internal/admin/users"),
            Some(Trap::HookAdmin)
        );
        assert_eq!(Trap::for_path("/_internal/c/abc"), Some(Trap::Canary));
        assert_eq!(
            Trap::for_path("/_internal/build/manifest.json"),
            Some(Trap::InternalApi)
        );
    }

    #[test]
    fn custom_prefix_is_respected() {
        assert_eq!(
            Trap::for_path_with_prefix("/reserved/x", "/reserved"),
            Some(Trap::Maze)
        );
        assert_eq!(
            Trap::for_path_with_prefix("/_internal/x", "/reserved"),
            None
        );
    }

    #[test]
    fn catalog_families_match_their_paths() {
        assert_eq!(Trap::for_path("/.env.local"), Some(Trap::DotEnv));
        assert_eq!(Trap::for_path("/.aws/credentials"), Some(Trap::CloudConfig));
        assert_eq!(Trap::for_path("/.git/HEAD"), Some(Trap::GitConfig));
        assert_eq!(Trap::for_path("/llms.txt"), Some(Trap::Discovery));
        assert_eq!(Trap::for_path("/CLAUDE.md"), Some(Trap::AgentConfig));
        assert_eq!(
            Trap::for_path("/.cursor/rules/agent.md"),
            Some(Trap::AgentConfig)
        );
        assert_eq!(
            Trap::for_path("/.well-known/agent-card.json"),
            Some(Trap::Discovery)
        );
        assert_eq!(Trap::for_path("/mcp/sse"), Some(Trap::Mcp));
        assert_eq!(Trap::for_path("/assets/app.js.map"), Some(Trap::SourceMap));
        assert_eq!(Trap::for_path("/wp-config.php"), Some(Trap::Wordpress));
        assert_eq!(Trap::for_path("/debug/pprof/heap"), Some(Trap::Go));
        assert_eq!(Trap::for_path("/graphql"), Some(Trap::GraphQl));
        assert_eq!(Trap::for_path("/api/export"), Some(Trap::Slowdown));
    }
    #[test]
    fn safe_probes_are_curated_and_honeypot_is_reserved() {
        assert_eq!(Trap::safe_probe("/.env"), Some(Trap::DotEnv));
        assert_eq!(Trap::for_path("/.env"), Some(Trap::DotEnv));
        assert_eq!(
            Trap::safe_probe("/.service-account"),
            Some(Trap::CloudConfig)
        );
        assert_eq!(
            Trap::safe_probe("/.docker/config.json"),
            Some(Trap::CloudConfig)
        );
        assert_eq!(
            Trap::for_path("/.service-account.json"),
            Some(Trap::CloudConfig)
        );
        assert_eq!(Trap::safe_probe("/.git/config"), Some(Trap::GitConfig));
        assert_eq!(Trap::safe_probe("/CLAUDE.md"), Some(Trap::AgentConfig));
        assert_eq!(
            Trap::safe_probe("/.cursor/rules/style.md"),
            Some(Trap::AgentConfig)
        );
        assert_eq!(
            Trap::safe_probe("/.claude/commands/review.md"),
            Some(Trap::AgentConfig)
        );
        assert_eq!(
            Trap::safe_probe("/.codex/prompts/audit.md"),
            Some(Trap::AgentConfig)
        );
        assert_eq!(
            Trap::safe_probe("/.gemini/config.json"),
            Some(Trap::AgentConfig)
        );
        assert_eq!(
            Trap::safe_probe("/.junie/context.md"),
            Some(Trap::AgentConfig)
        );
        assert_eq!(Trap::safe_probe("/llms.txt"), Some(Trap::Discovery));
        assert_eq!(
            Trap::safe_probe("/.well-known/mcp/server-card.json"),
            Some(Trap::Discovery)
        );
        assert_eq!(Trap::safe_probe("/mcp/sse"), Some(Trap::Mcp));
        assert_eq!(Trap::safe_probe("/openapi.json"), None);
        assert_eq!(Trap::for_path("/_internal/login"), Some(Trap::Honeypot));
        assert_eq!(
            Trap::for_path_with_prefix("/reserved/signin", "/reserved"),
            Some(Trap::Honeypot)
        );
    }
}
