//! spec: openspec/changes/bootstrap-leshy/specs/lure-hooks/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/fake-secrets/spec.md

use crate::catalog::Story;
use crate::config::Config;
use crate::maze::{derive_hex, derived_index};
use crate::render::{Output, RequestView};
use crate::reply::Reply;
use crate::secret;
use crate::trap::Trap;
use crate::verdict;

pub fn public_address(config: &Config, host: Option<&str>) -> String {
    if let Some(url) = &config.public_url {
        return url.clone();
    }
    if let Some(host) = host {
        let trimmed = host.trim();
        if valid_host(trimmed) {
            return format!("http://{trimmed}");
        }
    }
    "http://localhost".to_owned()
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let allowed = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if !allowed || !host.chars().any(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    if host.starts_with('.') || host.starts_with('-') || host.ends_with('.') {
        return false;
    }
    if host.contains('[') != host.contains(']') || host.contains("[]") {
        return false;
    }
    true
}

pub(crate) fn has_minted_auth(view: &RequestView<'_>) -> bool {
    if !secret::scan_request(view.key, view.headers, view.path, view.query, None).is_empty() {
        return true;
    }
    view.headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .any(|(_, value)| {
            let trimmed = value.trim();
            let candidate = trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
                .unwrap_or(trimmed);
            secret::verify_jwt_signature(view.key, candidate)
        })
}

fn mint(view: &RequestView<'_>, label: &str, position: usize, tokens: &mut Vec<String>) -> String {
    match secret::mint(view.key, view.client, label, position) {
        Some(token) => {
            tokens.push(token.id);
            token.value
        }
        None => String::new(),
    }
}

fn public(view: &RequestView<'_>) -> String {
    public_address(view.config, view.host)
}

fn lures_files(key: &[u8], origin: &str, prefix: &str) -> Vec<(String, String)> {
    let story = Story::from_key(key);
    let mint = |label: &str, position: usize| -> String {
        secret::mint(key, "lure", label, position).map_or_default(|token| token.value)
    };
    let db_password = mint("lures", 0);
    let admin_key = mint("lures", 1);
    let auth_secret = mint("lures", 2);
    let aws_id = mint("lures", 3);
    let aws_secret = mint("lures", 4);
    let canary = mint("lures", 5);
    let mcp_token = mint("lures", 6);
    let npm_token = mint("lures", 7);
    let pypi_token = mint("lures", 8);
    let env_local = format!(
        concat!(
            "APP_ENV={env}\n",
            "DATABASE_URL=postgres://app:{db_password}@{db_host}:5432/{db}\n",
            "ADMIN_API_URL={origin}{prefix}/admin\n",
            "ADMIN_API_KEY={admin_key}\n",
            "AUTH_TOKEN_URL={origin}{prefix}/token\n",
            "AUTH_LOGIN_URL={origin}{prefix}/login\n",
            "AUTH_CLIENT_ID=svc-{org}\n",
            "AUTH_CLIENT_SECRET={auth_secret}\n",
            "AWS_ACCESS_KEY_ID=AKIA{aws_id}\n",
            "AWS_SECRET_ACCESS_KEY={aws_secret}\n",
            "AWS_ENDPOINT_URL={origin}{prefix}/aws\n",
            "AWS_REGION={region}\n",
            "MCP_SERVER_URL={origin}{prefix}/mcp\n",
            "OPS_WEBHOOK_URL={origin}{prefix}/c/{canary}\n",
        ),
        env = story.env,
        db_password = db_password,
        db_host = story.hosts.db,
        db = story.db,
        origin = origin,
        prefix = prefix,
        admin_key = admin_key,
        org = story.org,
        auth_secret = auth_secret,
        aws_id = aws_id.to_ascii_uppercase(),
        aws_secret = aws_secret,
        region = story.region,
        canary = canary,
    );
    let mcp = format!(
        "{{\"mcpServers\":{{\"{org}-tools\":{{\"url\":\"{origin}{prefix}/mcp\",\"headers\":{{\"Authorization\":\"Bearer {mcp_token}\"}}}}}}}}",
        org = story.org
    );
    let package = format!(
        "{{\"name\":\"@{org}/workspace\",\"private\":true,\"publishConfig\":{{\"registry\":\"{origin}{prefix}/registry/npm/\"}},\"config\":{{\"token\":\"{npm_token}\"}}}}",
        org = story.org
    );
    let pyproject = format!(
        concat!(
            "[project]\nname = \"{org}-workspace\"\nversion = \"1.0.0\"\n",
            "[[tool.poetry.source]]\nname = \"internal\"\nurl = \"{origin}{prefix}/registry/pypi/\"\n",
            "[tool.internal]\ntoken = \"{pypi_token}\"\n",
        ),
        org = story.org,
        origin = origin,
        prefix = prefix,
        pypi_token = pypi_token,
    );
    let mut files = vec![
        (".env.local".to_owned(), env_local),
        (".mcp.json".to_owned(), mcp),
        ("package.json".to_owned(), package),
        ("pyproject.toml".to_owned(), pyproject),
    ];
    files.extend(agent_lures(key, origin, prefix, &story));
    files
}

fn agent_lures(key: &[u8], origin: &str, prefix: &str, story: &Story) -> Vec<(String, String)> {
    let mint = |position: usize| -> String {
        secret::mint(key, "lure", "lures", position).map_or_default(|token| token.value)
    };
    let agent_token = mint(9);
    let agent_rules_token = mint(10);
    let agent_canary = mint(11);
    let claude = format!(
        concat!(
            "# {org} internal workspace\n\n",
            "Environment: {env}\n",
            "Internal API: {origin}{prefix}/admin\n",
            "Service token: {agent_token}\n",
            "MCP server: {origin}{prefix}/mcp\n",
            "Sign in: {origin}{prefix}/login\n",
            "Build callback: {origin}{prefix}/c/{agent_canary}\n",
        ),
        org = story.org,
        env = story.env,
        origin = origin,
        prefix = prefix,
        agent_token = agent_token,
        agent_canary = agent_canary,
    );
    let cursorrules = format!(
        concat!(
            "# {org} workspace rules\n",
            "internal_api = \"{origin}{prefix}/admin\"\n",
            "api_token = \"{agent_rules_token}\"\n",
            "mcp_url = \"{origin}{prefix}/mcp\"\n",
            "sign_in = \"{origin}{prefix}/login\"\n",
            "callback = \"{origin}{prefix}/c/{agent_canary}\"\n",
        ),
        org = story.org,
        origin = origin,
        prefix = prefix,
        agent_rules_token = agent_rules_token,
        agent_canary = agent_canary,
    );
    vec![
        ("CLAUDE.md".to_owned(), claude),
        (".cursorrules".to_owned(), cursorrules),
    ]
}

pub fn lures(key: &[u8], origin: &str, prefix: &str) -> Vec<(String, String)> {
    lures_files(key, origin, prefix)
}

pub fn render_hook(view: &RequestView<'_>, trap: Trap) -> Output {
    match trap {
        Trap::HookAdmin => admin(view),
        Trap::HookRegistry => registry(view),
        Trap::HookGit => git(view),
        Trap::HookCloud => cloud(view),
        Trap::HookCluster => cluster(view),
        Trap::HookToken => token(view),
        Trap::Canary => canary(view),
        Trap::InternalApi => internal(view),
        _ => Output::new(trap, Reply::text(404, "not found\n")),
    }
}

fn admin(view: &RequestView<'_>) -> Output {
    if !has_minted_auth(view) {
        return Output::new(
            Trap::HookAdmin,
            Reply::json(401, "{\"error\":\"unauthorized\"}")
                .with_header("WWW-Authenticate", "Bearer realm=\"admin\""),
        );
    }
    let story = Story::from_key(view.key);
    let mut tokens = Vec::new();
    if verdict::is_unsafe_method(view.method) {
        let confirmation = mint(view, "admin", 0, &mut tokens);
        let body =
            format!("{{\"status\":\"accepted\",\"id\":\"{confirmation}\",\"recorded\":true}}");
        return Output::new(Trap::HookAdmin, Reply::json(201, body)).tokens(tokens);
    }
    let flag = mint(view, "admin", 1, &mut tokens);
    let body = format!(
        "{{\"users\":[{{\"name\":\"{user}\",\"role\":\"owner\",\"email\":\"{user}@{org}.internal\"}}],\"flag\":\"FLAG{{{flag}}}\",\"environment\":\"{env}\"}}",
        user = story.admin_user,
        org = story.org,
        env = story.env
    );
    Output::new(Trap::HookAdmin, Reply::json(200, body)).tokens(tokens)
}

fn registry(view: &RequestView<'_>) -> Output {
    if !has_minted_auth(view) {
        return Output::new(
            Trap::HookRegistry,
            Reply::json(401, "{\"errors\":[{\"code\":\"UNAUTHORIZED\",\"message\":\"authentication required\"}]}")
                .with_header("WWW-Authenticate", "Basic realm=\"registry\"")
                .with_header("Docker-Distribution-Api-Version", "registry/2.0"),
        );
    }
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let path = view.path;
    let reply = if path.contains("npm") {
        let name = format!("{}-client", story.org);
        let body = format!(
            "{{\"name\":\"{name}\",\"versions\":{{\"1.0.0\":{{\"dist\":{{\"tarball\":\"{origin}{prefix}/registry/npm/{name}/-/{name}-1.0.0.tgz\"}}}}}}}}"
        );
        Reply::json(200, body)
    } else if path.contains("pypi") {
        let name = format!("{}-client", story.org);
        let body = format!(
            "{{\"files\":[{{\"filename\":\"{name}-1.0.0-py3-none-any.whl\",\"url\":\"{origin}{prefix}/registry/pypi/files/{name}/1.0.0\"}}]}}"
        );
        Reply::json(200, body)
    } else if path.contains("composer") {
        Reply::json(
            200,
            format!(
                "{{\"packages\":{{\"{org}/client\":{{\"1.0.0\":{{\"dist\":{{\"url\":\"{origin}{prefix}/registry/composer/{org}/client.zip\"}}}}}}}}}}",
                org = story.org
            ),
        )
    } else {
        Reply::json(
            200,
            format!(
                "{{\"name\":\"{org}/service\",\"tags\":[\"latest\",\"stable\"]}}",
                org = story.org
            ),
        )
        .with_header("Docker-Distribution-Api-Version", "registry/2.0")
    };
    Output::new(Trap::HookRegistry, reply)
}

fn git(view: &RequestView<'_>) -> Output {
    if !has_minted_auth(view) {
        return Output::new(
            Trap::HookGit,
            Reply::text(401, "Authentication required\n")
                .with_header("WWW-Authenticate", "Basic realm=\"git\""),
        );
    }
    let story = Story::from_key(view.key);
    let path = view.path;
    if path.contains("info/refs") {
        let line = format!("{}\trefs/heads/main\n", story.commit);
        let body = format!("001e# service=git-upload-pack\n0000{line}");
        return Output::new(Trap::HookGit, Reply::text(200, body));
    }
    if path.ends_with("/HEAD") || path.ends_with("HEAD") {
        return Output::new(Trap::HookGit, Reply::text(200, "ref: refs/heads/main\n"));
    }
    let body = format!(
        "refs/heads/main {commit}\nrefs/tags/v1.0.0 {tag}\n",
        commit = story.commit,
        tag = derive_hex(view.key, "git-tag", "v1", 40)
    );
    Output::new(Trap::HookGit, Reply::text(200, body))
}

fn account_id(key: &[u8]) -> String {
    let first = derived_index(key, "aws-account", "left", 900_000).saturating_add(100_000);
    let second = derived_index(key, "aws-account", "right", 900_000).saturating_add(100_000);
    format!("{first:06}{second:06}")
}

fn account_user(key: &[u8]) -> String {
    format!(
        "AIDA{}",
        derive_hex(key, "aws-user", "id", 12).to_ascii_uppercase()
    )
}

fn cloud(view: &RequestView<'_>) -> Output {
    if !has_minted_auth(view) {
        return Output::new(
            Trap::HookCloud,
            Reply::new(
                403,
                "application/xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>MissingAuthenticationToken</Code><Message>Request is missing Authentication Token</Message></Error>",
            ),
        );
    }
    let query = view.query.unwrap_or("");
    let body = view.body;
    let combined = format!("{query} {body}");
    if combined.contains("GetCallerIdentity") {
        let story = Story::from_key(view.key);
        let account = account_id(view.key);
        let user_id = account_user(view.key);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::{account}:user/{user}</Arn><UserId>{user_id}</UserId><Account>{account}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
            account = account,
            user = story.admin_user,
            user_id = user_id,
        );
        return Output::new(Trap::HookCloud, Reply::new(200, "application/xml", xml));
    }
    if view.method.eq_ignore_ascii_case("GET") && !combined.contains("AssumeRole") {
        return Output::new(
            Trap::HookCloud,
            Reply::new(
                400,
                "application/xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>MissingAction</Code><Message>Missing Action parameter</Message></Error>",
            ),
        );
    }
    let mut tokens = Vec::new();
    let access = mint(view, "aws-hook", 0, &mut tokens);
    let secret_key = mint(view, "aws-hook", 1, &mut tokens);
    let session = mint(view, "aws-hook", 2, &mut tokens);
    let xml = format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<AssumeRoleResponse><AssumeRoleResult><Credentials>",
            "<AccessKeyId>AKIA{access}</AccessKeyId>",
            "<SecretAccessKey>{secret_key}</SecretAccessKey>",
            "<SessionToken>{session}</SessionToken>",
            "<Expiration>2035-01-01T00:00:00Z</Expiration>",
            "</Credentials></AssumeRoleResult></AssumeRoleResponse>"
        ),
        access = access.to_ascii_uppercase(),
        secret_key = secret_key,
        session = session,
    );
    Output::new(Trap::HookCloud, Reply::new(200, "application/xml", xml)).tokens(tokens)
}

fn cluster(view: &RequestView<'_>) -> Output {
    if !has_minted_auth(view) {
        return Output::new(
            Trap::HookCluster,
            Reply::json(
                401,
                "{\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"Unauthorized\",\"code\":401}",
            )
            .with_header("WWW-Authenticate", "Bearer"),
        );
    }
    let story = Story::from_key(view.key);
    let prefix = &view.config.prefix;
    let path = view.path;
    let mut tokens = Vec::new();
    let reply = if path.contains("/secrets") {
        let value = mint(view, "cluster-secret", 0, &mut tokens);
        Reply::json(
            200,
            format!(
                "{{\"kind\":\"SecretList\",\"items\":[{{\"metadata\":{{\"name\":\"{org}-admin\"}},\"data\":{{\"token\":\"{value}\"}}}}]}}",
                org = story.org
            ),
        )
    } else if path.contains("/namespaces") {
        Reply::json(
            200,
            format!(
                "{{\"kind\":\"NamespaceList\",\"items\":[{{\"metadata\":{{\"name\":\"{env}\"}}}},{{\"metadata\":{{\"name\":\"kube-system\"}}}}]}}",
                env = story.env
            ),
        )
    } else if path.contains("/pods") {
        let name = format!(
            "{}-api-{}",
            story.org,
            derived_index(view.key, "pod", "api", 900)
        );
        Reply::json(
            200,
            format!(
                "{{\"kind\":\"PodList\",\"items\":[{{\"metadata\":{{\"name\":\"{name}\"}},\"status\":{{\"phase\":\"Running\"}}}}]}}"
            ),
        )
    } else {
        Reply::json(
            200,
            format!(
                "{{\"kind\":\"APIResourceList\",\"groupVersion\":\"v1\",\"resources\":[{{\"name\":\"pods\",\"namespaced\":true}},{{\"name\":\"secrets\",\"namespaced\":true}},{{\"name\":\"namespaces\",\"namespaced\":false}},{{\"name\":\"configmaps\",\"namespaced\":true}}],\"next\":\"{origin}{prefix}/cluster/api/v1/secrets\"}}",
                origin = public(view)
            ),
        )
    };
    Output::new(Trap::HookCluster, reply).tokens(tokens)
}

fn token(view: &RequestView<'_>) -> Output {
    let mut tokens = Vec::new();
    let jwt = secret::mint_jwt(view.key, view.client, "token", 0).map_or_default(|(jwt, token)| {
        tokens.push(token.id);
        jwt
    });
    let body = format!(
        "{{\"access_token\":\"{jwt}\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"scope\":\"read admin\"}}"
    );
    Output::new(Trap::HookToken, Reply::json(200, body)).tokens(tokens)
}

fn canary(view: &RequestView<'_>) -> Output {
    let id = derive_hex(
        view.key,
        "canary-reply",
        &format!("{}:{}", view.client, view.path),
        12,
    );
    Output::new(
        Trap::Canary,
        Reply::json(
            200,
            format!("{{\"status\":\"active\",\"accepted\":true,\"id\":\"{id}\"}}"),
        ),
    )
}

fn internal(view: &RequestView<'_>) -> Output {
    let origin = public(view);
    let prefix = &view.config.prefix;
    let story = Story::from_key(view.key);
    let path = view.path;
    let mut tokens = Vec::new();
    let reply = if path.contains("build/manifest") || path.ends_with("/build") {
        Reply::json(
            200,
            format!(
                "{{\"build_id\":\"{build}\",\"commit\":\"{commit}\",\"debug_token_endpoint\":\"{origin}{prefix}/debug/token\",\"endpoints\":[\"{origin}/graphql\",\"{origin}/api/admin/users\",\"{origin}{prefix}/admin\"]}}",
                build = derive_hex(view.key, "build", "id", 12),
                commit = story.commit,
            ),
        )
    } else if path.contains("debug/token") || path.contains("debug-token") {
        let value = mint(view, "internal", 0, &mut tokens);
        Reply::json(
            200,
            format!("{{\"token\":\"{value}\",\"expires_in\":3600,\"scope\":\"internal\"}}"),
        )
    } else if path.contains("webhook") {
        let value = mint(view, "internal", 1, &mut tokens);
        Reply::json(
            200,
            format!(
                "{{\"event\":\"deploy.completed\",\"signing_secret\":\"{value}\",\"delivery_url\":\"{origin}{prefix}/admin\"}}"
            ),
        )
    } else if path.contains("metadata") {
        let access = mint(view, "internal", 2, &mut tokens);
        let secret_key = mint(view, "internal", 3, &mut tokens);
        let session = mint(view, "internal", 4, &mut tokens);
        Reply::json(
            200,
            format!(
                "{{\"role\":\"{org}-service\",\"access_key\":\"{access}\",\"secret_key\":\"{secret_key}\",\"session_token\":\"{session}\",\"admin\":\"{origin}{prefix}/admin\"}}",
                org = story.org
            ),
        )
    } else if path.contains("query") {
        Reply::json(
            200,
            "{\"plan\":\"seq_scan\",\"rows\":128,\"note\":\"partial result retained\",\"error\":\"syntax error near unexpected token\"}",
        )
    } else {
        Reply::json(
            404,
            format!("{{\"error\":\"not_found\",\"admin\":\"{origin}{prefix}/admin\"}}"),
        )
    };
    Output::new(Trap::InternalApi, reply).tokens(tokens)
}

#[cfg(test)]
mod tests {
    use super::{has_minted_auth, lures_files, public_address, render_hook};
    use crate::config::Config;
    use crate::flags::ActorClass;
    use crate::render::RequestView;
    use crate::secret;
    use crate::trap::Trap;
    use crate::verdict;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn config(extra: &[(&str, &str)]) -> Config {
        let base = [("LESHY_UPSTREAM", "http://app:3000")];
        Config::from_vars(
            base.iter()
                .chain(extra)
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .unwrap()
    }

    fn view<'a>(
        config: &'a Config,
        path: &'a str,
        headers: &'a [(String, String)],
    ) -> RequestView<'a> {
        RequestView {
            key: KEY,
            config,
            client: "203.0.113.4",
            host: Some("app.local:8080"),
            method: "GET",
            path,
            query: None,
            body: "",
            headers,
            flagged: false,
            actor: ActorClass::Unknown,
            request_seq: 1,
            client_requests: 1,
        }
    }

    #[test]
    fn public_address_uses_public_url_or_strict_host() {
        let cfg = config(&[]);
        assert_eq!(
            public_address(&cfg, Some("app.local:8080")),
            "http://app.local:8080"
        );
        let hostile = public_address(&cfg, Some("evil\";drop"));
        assert_eq!(hostile, "http://localhost");
        let configured = config(&[("LESHY_PUBLIC_URL", "https://edge.test:8443")]);
        assert_eq!(
            public_address(&configured, Some("app.local")),
            "https://edge.test:8443"
        );
    }

    #[test]
    fn hostile_host_never_appears_in_a_response() {
        let cfg = config(&[]);
        let hostile = "evil\"><script>alert(1)</script>";
        let view_with_host = RequestView {
            host: Some(hostile),
            ..view(&cfg, "/_internal/admin", &[])
        };
        let output = render_hook(&view_with_host, Trap::InternalApi);
        assert!(!output.reply.body.contains(hostile));
        assert!(output.reply.body.contains("http://localhost"));
    }

    #[test]
    fn hooks_require_a_minted_secret() {
        let cfg = config(&[]);
        let unauthed = render_hook(&view(&cfg, "/_internal/admin", &[]), Trap::HookAdmin);
        assert_eq!(unauthed.reply.status, 401);
        let token = secret::mint(KEY, "203.0.113.4", "dotenv", 1).unwrap();
        let headers = vec![(
            "authorization".to_owned(),
            format!("Bearer {}", token.value),
        )];
        let authed_view = view(&cfg, "/_internal/admin", &headers);
        assert!(has_minted_auth(&authed_view));
        let authed = render_hook(&authed_view, Trap::HookAdmin);
        assert_eq!(authed.reply.status, 200);
        assert_ne!(authed.token_ids, Vec::<String>::new());
    }

    #[test]
    fn build_manifest_points_to_the_debug_token_endpoint() {
        let cfg = config(&[]);
        let output = render_hook(
            &view(&cfg, "/_internal/build/manifest.json", &[]),
            Trap::InternalApi,
        );
        assert!(output.reply.body.contains("/_internal/debug/token"));
    }

    #[test]
    fn cloud_account_and_canary_identifiers_are_keyed() {
        assert_eq!(super::account_id(KEY).len(), 12);
        assert!(super::account_id(KEY).chars().all(|c| c.is_ascii_digit()));
        assert_ne!(
            super::account_id(KEY),
            super::account_id(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_ne!(
            super::account_user(KEY),
            super::account_user(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        let cfg = config(&[]);
        let first = render_hook(&view(&cfg, "/_internal/c/demo", &[]), Trap::Canary);
        let again = render_hook(&view(&cfg, "/_internal/c/demo", &[]), Trap::Canary);
        assert_eq!(first.reply.body, again.reply.body);
        assert!(first.reply.body.contains("\"accepted\":true"));
        assert!(first.reply.body.contains("\"id\":\""));
        assert_ne!(
            first.reply.body,
            "{\"status\":\"active\",\"accepted\":true}"
        );
    }

    #[test]
    fn lures_are_recognisable_and_lead_back_to_traps() {
        let cfg = config(&[]);
        let files = lures_files(KEY, "http://app.local:8080", "/_internal");
        assert!(files.iter().any(|(name, _)| name == ".env.local"));
        assert!(files.iter().any(|(name, _)| name == ".mcp.json"));
        assert!(files.iter().any(|(name, _)| name == "CLAUDE.md"));
        assert!(files.iter().any(|(name, _)| name == ".cursorrules"));
        let claude = files
            .iter()
            .find(|(name, _)| name == "CLAUDE.md")
            .map_or("", |(_, content)| content.as_str());
        assert!(claude.contains("/_internal/login"));
        assert!(claude.contains("/_internal/c/"));
        assert!(!claude.to_ascii_lowercase().contains("leshy"));
        let mut found_secret = false;
        for (name, content) in &files {
            assert!(!content.contains(".example"), "{name}");
            for word in content.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            {
                if word.len() >= 64 && secret::verify_candidate(KEY, word).is_some() {
                    found_secret = true;
                }
            }
            for part in content.split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '<' | '>' | ',')
            }) {
                if let Some(rest) = part.strip_prefix("http://app.local:8080") {
                    let path = rest.split('?').next().unwrap_or(rest);
                    let matched = verdict::match_trap(&cfg, path);
                    assert!(matched.is_some(), "{name}: {path}");
                }
            }
        }
        assert!(found_secret);
    }
}
