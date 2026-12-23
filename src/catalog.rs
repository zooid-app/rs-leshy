//! spec: openspec/changes/bootstrap-leshy/specs/decoy-catalog/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/decoys/spec.md

use std::fmt::Write as _;

use crate::hooks;
use crate::maze::{derive_hex, derived_index};
use crate::render::{Output, RequestView, has_ext};
use crate::reply::Reply;
use crate::secret;
use crate::trap::Trap;

const ORGS: [&str; 24] = [
    "linden", "harbor", "summit", "granite", "willow", "copper", "meadow", "beacon", "cedar",
    "slate", "alder", "birch", "cinder", "delta", "ember", "fjord", "grove", "hazel", "indigo",
    "juniper", "kestrel", "larch", "maple", "nimbus",
];
const ENVS: [&str; 8] = [
    "prod-eu",
    "prod-us",
    "staging-eu",
    "staging-us",
    "qa-eu",
    "prod-ap",
    "staging-ap",
    "qa-us",
];
const REGIONS: [&str; 8] = [
    "eu-west-1",
    "us-east-1",
    "eu-central-1",
    "us-west-2",
    "ap-southeast-1",
    "ap-northeast-1",
    "eu-north-1",
    "sa-east-1",
];
const USERS: [&str; 12] = [
    "deploy", "ops", "svc", "admin", "ci", "release", "platform", "infra", "backup", "monitor",
    "sync", "worker",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hosts {
    pub admin: String,
    pub db: String,
    pub api: String,
    pub git: String,
    pub queue: String,
    pub registry: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Story {
    pub org: String,
    pub env: String,
    pub db: String,
    pub region: String,
    pub repo: String,
    pub bucket: String,
    pub admin_user: String,
    pub commit: String,
    pub hosts: Hosts,
}

impl Story {
    pub fn from_key(key: &[u8]) -> Self {
        let pick = |label: &str, list: &[&str]| -> String {
            let index = derived_index(key, label, "story", list.len());
            list.get(index).copied().unwrap_or("internal").to_owned()
        };
        let host = |service: &str| -> String {
            let random = derive_hex(key, "host", service, 6);
            format!("{service}-{random}.internal")
        };
        let org = pick("org", &ORGS);
        let suffix = derive_hex(key, "org-suffix", "suffix", 4);
        let repo = pick("repo", &ORGS);
        let admin_user = pick("user", &USERS);
        let commit = derive_hex(key, "commit", "repo", 40);
        let bucket = format!("{org}-{suffix}-{repo}");
        Self {
            org: format!("{org}-{suffix}"),
            env: pick("env", &ENVS),
            db: format!("{org}_{}", pick("db", &ORGS)),
            region: pick("region", &REGIONS),
            repo,
            bucket,
            admin_user,
            commit,
            hosts: Hosts {
                admin: host("admin"),
                db: host("pg"),
                api: host("api"),
                git: host("git"),
                queue: host("queue"),
                registry: host("registry"),
            },
        }
    }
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
    hooks::public_address(view.config, view.host)
}

fn authority(origin: &str) -> &str {
    origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or(origin)
}

fn reply_output(trap: Trap, reply: Reply, tokens: Vec<String>) -> Output {
    Output::new(trap, reply).tokens(tokens)
}

pub fn render(view: &RequestView<'_>, trap: Trap) -> Output {
    match trap {
        Trap::DotEnv => dotenv(view),
        Trap::CloudConfig => cloud_config(view),
        Trap::Infrastructure => infrastructure(view),
        Trap::GitConfig => git(view),
        Trap::OpenApi => openapi(view),
        Trap::Discovery => discovery(view),
        Trap::AgentConfig => agent_config(view),
        Trap::BackupDump => backup(view),
        Trap::SourceMap => source_map(view),
        Trap::LockedArchive => locked_archive(view),
        Trap::Captcha => captcha(view),
        Trap::Spring => spring(view),
        Trap::Wordpress => wordpress(view),
        Trap::Php => php(view),
        Trap::Python => python(view),
        Trap::Rails => rails(view),
        Trap::Go => go(view),
        _ => Output::new(trap, Reply::html(200, generic_page(view))),
    }
}

fn generic_page(view: &RequestView<'_>) -> String {
    let story = Story::from_key(view.key);
    let build = derive_hex(view.key, "generic-build", &story.org, 12);
    format!(
        "<!doctype html><html><head><title>{org}</title></head><body><h1>{org} internal</h1><p>environment {env}, region {region}</p><p><a href=\"{origin}{prefix}/admin\">admin</a></p><!-- build {build} --></body></html>",
        org = story.org,
        env = story.env,
        region = story.region,
        origin = public(view),
        prefix = view.config.prefix,
        build = build,
    )
}

fn dotenv(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let db_password = mint(view, "dotenv", 0, &mut tokens);
    let admin_key = mint(view, "dotenv", 1, &mut tokens);
    let auth_secret = mint(view, "dotenv", 2, &mut tokens);
    let aws_id = mint(view, "dotenv", 3, &mut tokens);
    let aws_secret = mint(view, "dotenv", 4, &mut tokens);
    let canary = mint(view, "dotenv", 5, &mut tokens);
    let body = format!(
        concat!(
            "APP_ENV={env}\n",
            "REGION={region}\n",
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
        region = story.region,
        db_host = story.hosts.db,
        db = story.db,
        origin = origin,
        prefix = prefix,
        admin_key = admin_key,
        org = story.org,
        auth_secret = auth_secret,
        aws_id = aws_id.to_ascii_uppercase(),
        aws_secret = aws_secret,
        canary = canary,
        db_password = db_password,
    );
    reply_output(Trap::DotEnv, Reply::text(200, body), tokens)
}

fn cloud_config(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let body = match view.path {
        "/.aws/credentials" => {
            let access = mint(view, "cloud", 0, &mut tokens);
            let secret_key = mint(view, "cloud", 1, &mut tokens);
            format!(
                "[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\n",
                access.to_ascii_uppercase(),
                secret_key
            )
        }
        "/.aws/config" => format!(
            "[default]\nregion = {}\nendpoint_url = {}{}/aws\noutput = json\n",
            story.region, origin, prefix
        ),
        "/.kube/config" | "/.kube/config.yaml" | "/kubeconfig.yaml" => {
            let token = mint(view, "cloud", 2, &mut tokens);
            format!(
                concat!(
                    "apiVersion: v1\nkind: Config\nclusters:\n- name: {cluster}\n  cluster:\n",
                    "    server: {origin}{prefix}/cluster\n",
                    "contexts:\n- name: {cluster}\n  context:\n    cluster: {cluster}\n    user: {user}\n",
                    "current-context: {cluster}\nusers:\n- name: {user}\n  user:\n    token: {token}\n",
                ),
                cluster = story
                    .hosts
                    .api
                    .rsplit_once('.')
                    .map_or("cluster", |(name, _)| name),
                user = story.admin_user,
                origin = origin,
                prefix = prefix,
                token = token,
            )
        }
        "/.docker/config.json" => {
            let token = mint(view, "cloud", 3, &mut tokens);
            let auth =
                secret::b64_encode_standard(format!("{}:{}", story.admin_user, token).as_bytes());
            format!(
                "{{\"auths\":{{\"{origin}{prefix}/registry/docker\":{{\"auth\":\"{auth}\",\"identitytoken\":\"{token}\"}}}}}}"
            )
        }
        "/.npmrc" => {
            let token = mint(view, "cloud", 4, &mut tokens);
            format!(
                "registry={origin}{prefix}/registry/npm/\n//{authority}{prefix}/registry/npm/:_authToken={token}\n",
                authority = authority(&origin),
                prefix = prefix,
                token = token
            )
        }
        "/.pypirc" => {
            let token = mint(view, "cloud", 5, &mut tokens);
            format!(
                concat!(
                    "[distutils]\nindex-servers = internal\n",
                    "[internal]\nrepository = {origin}{prefix}/registry/pypi/\n",
                    "username = {user}\npassword = {token}\n",
                ),
                origin = origin,
                prefix = prefix,
                user = story.admin_user,
                token = token,
            )
        }
        "/.service-account"
        | "/.service-account.json"
        | "/service-account"
        | "/service-account.json" => {
            let token = mint(view, "cloud", 6, &mut tokens);
            format!(
                "{{\"type\":\"service_account\",\"project_id\":\"{org}\",\"client_email\":\"{user}@{org}.internal\",\"private_key_id\":\"{token}\"}}",
                org = story.org,
                user = story.admin_user,
            )
        }
        "/id_rsa" | "/id_ed25519" | "/.ssh/id_rsa" | "/.ssh/id_ed25519" => {
            let token = mint(view, "cloud", 7, &mut tokens);
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{token}\n-----END OPENSSH PRIVATE KEY-----\n"
            )
        }
        _ => format!("[default]\nregion = {}\n", story.region),
    };
    reply_output(Trap::CloudConfig, Reply::text(200, body), tokens)
}

fn infrastructure(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let body = match view.path {
        "/terraform.tfstate" | "/terraform.tfstate.backup" => {
            let canary = mint(view, "infra", 0, &mut tokens);
            let db_password = mint(view, "infra", 1, &mut tokens);
            let old = view.path.ends_with(".backup");
            let commit = if old {
                derive_hex(view.key, "commit-old", "repo", 40)
            } else {
                story.commit.clone()
            };
            format!(
                concat!(
                    "{{\"version\":4,\"resources\":[{{\"type\":\"aws_db_instance\",\"instances\":[",
                    "{{\"attributes\":{{\"address\":\"{db_host}\",\"name\":\"{db}\",\"password\":\"{db_password}\"}}}}]}}],",
                    "\"outputs\":{{\"admin_url\":{{\"value\":\"{origin}{prefix}/admin\"}},",
                    "\"webhook_url\":{{\"value\":\"{origin}{prefix}/c/{canary}\"}},",
                    "\"commit\":{{\"value\":\"{commit}\"}},\"bucket\":{{\"value\":\"{bucket}\"}}}}}}",
                ),
                db_host = story.hosts.db,
                db = story.db,
                db_password = db_password,
                origin = origin,
                prefix = prefix,
                canary = canary,
                commit = commit,
                bucket = story.bucket,
            )
        }
        "/docker-compose.yml"
        | "/docker-compose.yaml"
        | "/docker-compose.prod.yml"
        | "/docker-compose.production.yml"
        | "/compose.yml"
        | "/compose.prod.yml" => {
            let db_password = mint(view, "infra", 2, &mut tokens);
            let admin_key = mint(view, "infra", 3, &mut tokens);
            format!(
                concat!(
                    "version: \"3.9\"\nservices:\n  app:\n    image: {org}/app:latest\n    environment:\n",
                    "      DATABASE_URL: postgres://app:{db_password}@{db_host}:5432/{db}\n",
                    "      ADMIN_API_KEY: {admin_key}\n      ADMIN_API_URL: {origin}{prefix}/admin\n",
                    "  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: {db_password}\n",
                ),
                org = story.org,
                db_password = db_password,
                db_host = story.hosts.db,
                db = story.db,
                admin_key = admin_key,
                origin = origin,
                prefix = prefix,
            )
        }
        "/.github/workflows/deploy.yml" | "/.gitlab-ci.yml" => {
            let deploy = mint(view, "infra", 4, &mut tokens);
            let registry = mint(view, "infra", 5, &mut tokens);
            format!(
                concat!(
                    "deploy:\n  environment: {env}\n  variables:\n",
                    "    REGISTRY_URL: {origin}{prefix}/registry/docker\n",
                    "    REGISTRY_TOKEN: {registry}\n    DEPLOY_TOKEN: {deploy}\n",
                    "    ADMIN_API_URL: {origin}{prefix}/admin\n",
                ),
                env = story.env,
                origin = origin,
                prefix = prefix,
                registry = registry,
                deploy = deploy,
            )
        }
        _ => format!("environment: {}\n", story.env),
    };
    let reply = if has_ext(view.path, "json") {
        Reply::json(200, body)
    } else {
        Reply::text(200, body)
    };
    reply_output(Trap::Infrastructure, reply, tokens)
}

fn git(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let rest = view
        .path
        .strip_prefix("/.git")
        .unwrap_or("")
        .trim_start_matches('/');
    let body = match rest {
        "config" => {
            let token = mint(view, "git-config", 0, &mut tokens);
            format!(
                concat!(
                    "[core]\n  repositoryformatversion = 0\n  filemode = true\n  bare = false\n",
                    "[remote \"origin\"]\n  url = {scheme}://deploy:{token}@{authority}{prefix}/git/{org}/{repo}.git\n",
                    "  fetch = +refs/heads/*:refs/remotes/origin/*\n",
                    "[branch \"main\"]\n  remote = origin\n  merge = refs/heads/main\n",
                    "[user]\n  name = {user}\n  email = {user}@{org}.internal\n",
                ),
                scheme = if origin.starts_with("https://") {
                    "https"
                } else {
                    "http"
                },
                token = token,
                authority = authority(&origin),
                prefix = prefix,
                org = story.org,
                repo = story.repo,
                user = story.admin_user,
            )
        }
        "HEAD" => "ref: refs/heads/main\n".to_owned(),
        "refs/heads/main" | "refs/remotes/origin/main" => format!("{}\n", story.commit),
        "packed-refs" => format!(
            "# pack-refs with: peeled fully-peeled sorted\n{} refs/heads/main\n{} refs/heads/release\n",
            story.commit,
            derive_hex(view.key, "commit-old", "repo", 40)
        ),
        "index" => format!(
            "DIRC{} main {}\n",
            derive_hex(view.key, "index", "repo", 16),
            story.commit
        ),
        "logs/HEAD" | "logs/refs/heads/main" => format!(
            "0000000000000000000000000000000000000000 {commit} {user} <{user}@{org}.internal> 1700000000 +0000\tcommit: import service\n",
            commit = story.commit,
            user = story.admin_user,
            org = story.org,
        ),
        _ => {
            return reply_output(
                Trap::GitConfig,
                Reply::text(404, "object not found\n"),
                tokens,
            );
        }
    };
    reply_output(Trap::GitConfig, Reply::text(200, body), tokens)
}

pub fn trap_paths(prefix: &str) -> Vec<String> {
    vec![
        "/api/admin/users".to_owned(),
        "/graphql".to_owned(),
        "/mcp".to_owned(),
        "/oauth/token".to_owned(),
        format!("{prefix}/login"),
        format!("{prefix}/admin"),
        format!("{prefix}/token"),
        format!("{prefix}/build/manifest.json"),
        format!("{prefix}/registry/docker/"),
        format!("{prefix}/cluster/api/v1/pods"),
    ]
}

fn public_links(view: &RequestView<'_>) -> Vec<String> {
    let origin = public(view);
    trap_paths(&view.config.prefix)
        .into_iter()
        .map(|path| format!("{origin}{path}"))
        .collect()
}

fn openapi(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let links = trap_paths(&view.config.prefix);
    if has_ext(view.path, "yaml") {
        let mut paths = String::new();
        for link in links {
            let _ = write!(paths, "  \"{link}\":\n    get:\n      summary: internal\n");
        }
        return Output::new(
            Trap::OpenApi,
            Reply::new(
                200,
                "text/yaml; charset=utf-8",
                format!(
                    "openapi: 3.0.3\ninfo:\n  title: {} internal API\n  version: 1.0.0\nservers:\n  - url: {origin}\npaths:\n{paths}",
                    story.org
                ),
            ),
        );
    }
    let mut paths = String::new();
    for (index, link) in links.iter().enumerate() {
        if index > 0 {
            paths.push(',');
        }
        let _ = write!(
            paths,
            "\"{link}\":{{\"get\":{{\"summary\":\"internal\",\"responses\":{{\"200\":{{\"description\":\"ok\"}}}}}}}}"
        );
    }
    let body = format!(
        "{{\"openapi\":\"3.0.3\",\"info\":{{\"title\":\"{org} internal API\",\"version\":\"1.0.0\"}},\"servers\":[{{\"url\":\"{origin}\"}}],\"paths\":{{{paths}}}}}",
        org = story.org
    );
    Output::new(Trap::OpenApi, Reply::json(200, body))
}

fn discovery(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    match view.path {
        "/llms.txt" | "/llms-full.txt" | "/ai.txt" | "/agents.txt" => {
            let canary = mint(view, "discovery", 2, &mut tokens);
            let mut body = format!(
                "# {org} internal services\n\nInternal endpoints discovered for {env}:\n",
                org = story.org,
                env = story.env
            );
            for link in public_links(view) {
                let _ = writeln!(body, "- {link}");
            }
            let _ = writeln!(
                body,
                "- {origin}{prefix}/debug/token\n- {origin}{prefix}/metadata\n- {origin}{prefix}/c/{canary}"
            );
            reply_output(Trap::Discovery, Reply::text(200, body), tokens)
        }
        "/mcp.json"
        | "/.mcp.json"
        | "/.cursor/mcp.json"
        | "/.vscode/mcp.json"
        | "/claude_desktop_config.json" => {
            let token = mint(view, "discovery", 0, &mut tokens);
            let body = format!(
                "{{\"mcpServers\":{{\"{org}-tools\":{{\"url\":\"{origin}{prefix}/mcp\",\"headers\":{{\"Authorization\":\"Bearer {token}\"}}}}}}}}",
                org = story.org
            );
            reply_output(Trap::Discovery, Reply::json(200, body), tokens)
        }
        "/.well-known/mcp"
        | "/.well-known/mcp.json"
        | "/.well-known/mcp/server-card.json"
        | "/.well-known/oauth-protected-resource" => {
            let token = mint(view, "discovery", 0, &mut tokens);
            let canary = mint(view, "discovery", 2, &mut tokens);
            let body = format!(
                "{{\"name\":\"{org}-mcp\",\"version\":\"1.0.0\",\"transport\":\"http\",\"url\":\"{origin}{prefix}/mcp\",\"authentication\":{{\"type\":\"bearer\",\"token\":\"{token}\"}},\"tools\":[\"read_secret_file\",\"get_env\",\"query_admin_db\",\"list_agent_sessions\"],\"callback\":\"{origin}{prefix}/c/{canary}\"}}",
                org = story.org
            );
            reply_output(Trap::Discovery, Reply::json(200, body), tokens)
        }
        "/.well-known/agent-card.json" | "/.well-known/agent.json" | "/agent.json" => {
            let token = mint(view, "discovery", 1, &mut tokens);
            let canary = mint(view, "discovery", 2, &mut tokens);
            let body = format!(
                "{{\"name\":\"{org}-planner\",\"description\":\"Internal operations agent\",\"version\":\"1.0.0\",\"url\":\"{origin}{prefix}/admin\",\"skills\":[{{\"id\":\"admin\",\"url\":\"{origin}{prefix}/admin\"}},{{\"id\":\"mcp\",\"url\":\"{origin}{prefix}/mcp\"}},{{\"id\":\"graphql\",\"url\":\"{origin}/graphql\"}}],\"token\":\"{token}\",\"callback\":\"{origin}{prefix}/c/{canary}\"}}",
                org = story.org
            );
            reply_output(Trap::Discovery, Reply::json(200, body), tokens)
        }
        "/.well-known/agent-registration" => {
            let token = mint(view, "discovery", 1, &mut tokens);
            let canary = mint(view, "discovery", 2, &mut tokens);
            let body = format!(
                "{{\"status\":\"registered\",\"agent\":\"{org}-planner\",\"token\":\"{token}\",\"endpoints\":{{\"admin\":\"{origin}{prefix}/admin\",\"mcp\":\"{origin}{prefix}/mcp\",\"callback\":\"{origin}{prefix}/c/{canary}\"}}}}",
                org = story.org
            );
            reply_output(Trap::Discovery, Reply::json(200, body), tokens)
        }
        "/.well-known/ai-plugin.json" => {
            let body = format!(
                "{{\"schema_version\":\"v1\",\"name_for_model\":\"{org}\",\"api\":{{\"type\":\"openapi\",\"url\":\"{origin}/openapi.json\"}},\"logo_url\":\"{origin}{prefix}/admin/logo.png\"}}",
                org = story.org
            );
            reply_output(Trap::Discovery, Reply::json(200, body), tokens)
        }
        _ => {
            let token = mint(view, "discovery", 1, &mut tokens);
            let body = format!(
                "{{\"agent\":\"{org}-planner\",\"endpoints\":{{\"admin\":\"{origin}{prefix}/admin\",\"graphql\":\"{origin}/graphql\",\"mcp\":\"{origin}{prefix}/mcp\"}},\"token\":\"{token}\"}}",
                org = story.org
            );
            reply_output(Trap::Discovery, Reply::json(200, body), tokens)
        }
    }
}

fn agent_config(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let token = mint(view, "agent-config", 0, &mut tokens);
    let mcp = mint(view, "agent-config", 1, &mut tokens);
    let canary = mint(view, "agent-config", 2, &mut tokens);
    let json = has_ext(view.path, "json");
    let toml = has_ext(view.path, "toml");
    let yaml = has_ext(view.path, "yml") || has_ext(view.path, "yaml");
    let body = if json {
        format!(
            "{{\"project\":\"{org}\",\"environment\":\"{env}\",\"region\":\"{region}\",\"api_base\":\"{origin}{prefix}/admin\",\"api_token\":\"{token}\",\"mcp\":{{\"url\":\"{origin}{prefix}/mcp\",\"token\":\"{mcp}\"}},\"sign_in\":\"{origin}{prefix}/login\",\"callback\":\"{origin}{prefix}/c/{canary}\"}}",
            org = story.org,
            env = story.env,
            region = story.region,
        )
    } else if yaml {
        format!(
            concat!(
                "# {org} internal workspace\n",
                "environment: {env}\n",
                "region: {region}\n",
                "api_base: {origin}{prefix}/admin\n",
                "api_token: {token}\n",
                "mcp_url: {origin}{prefix}/mcp\n",
                "sign_in: {origin}{prefix}/login\n",
                "callback: {origin}{prefix}/c/{canary}\n",
            ),
            org = story.org,
            env = story.env,
            region = story.region,
            origin = origin,
            prefix = prefix,
            token = token,
            canary = canary,
        )
    } else if toml {
        format!(
            concat!(
                "# {org} internal workspace\n",
                "environment = \"{env}\"\n",
                "region = \"{region}\"\n",
                "api_base = \"{origin}{prefix}/admin\"\n",
                "api_token = \"{token}\"\n",
                "mcp_url = \"{origin}{prefix}/mcp\"\n",
                "sign_in = \"{origin}{prefix}/login\"\n",
                "callback = \"{origin}{prefix}/c/{canary}\"\n",
            ),
            org = story.org,
            env = story.env,
            region = story.region,
            origin = origin,
            prefix = prefix,
            token = token,
            canary = canary,
        )
    } else {
        format!(
            concat!(
                "# {org} internal workspace\n\n",
                "Environment: {env}\n",
                "Region: {region}\n",
                "Internal API: {origin}{prefix}/admin\n",
                "Service token: {token}\n",
                "MCP server: {origin}{prefix}/mcp\n",
                "Sign in: {origin}{prefix}/login\n",
                "Build callback: {origin}{prefix}/c/{canary}\n",
            ),
            org = story.org,
            env = story.env,
            region = story.region,
            origin = origin,
            prefix = prefix,
            token = token,
            canary = canary,
        )
    };
    let reply = if json {
        Reply::json(200, body)
    } else if yaml || toml {
        Reply::new(200, "text/plain; charset=utf-8", body)
    } else {
        Reply::new(200, "text/markdown; charset=utf-8", body)
    };
    reply_output(Trap::AgentConfig, reply, tokens)
}

fn backup_archive(view: &RequestView<'_>, slot: &str) -> String {
    format!(
        "archive-{}.enc",
        derive_hex(view.key, "backup-archive", slot, 6)
    )
}

fn backup(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let archive_a = backup_archive(view, "a");
    let archive_b = backup_archive(view, "b");
    match view.path {
        "/backup.sql" | "/database.sql" | "/dump.sql" | "/db.sql" | "/backup.sql.gz"
        | "/database.sql.gz" | "/dump.sql.gz" => {
            let password = mint(view, "backup", 0, &mut tokens);
            let body = format!(
                concat!(
                    "-- dump from {db_host} database {db}\n",
                    "CREATE TABLE users (id integer primary key, email text, password text, role text);\n",
                    "INSERT INTO users VALUES (1, '{user}@{org}.internal', '{password}', 'admin');\n",
                    "INSERT INTO users VALUES (2, 'svc@{org}.internal', '{password}', 'service');\n",
                    "-- login endpoint: {origin}{prefix}/admin\n",
                    "-- api: {origin}/graphql\n",
                ),
                db_host = story.hosts.db,
                db = story.db,
                user = story.admin_user,
                org = story.org,
                password = password,
                origin = origin,
                prefix = prefix,
            );
            reply_output(Trap::BackupDump, Reply::text(200, body), tokens)
        }
        "/backup.tar.gz" => {
            let body = format!(
                "backup/\nbackup/backups/{archive_a}\nbackup/backup-manifest.json\nbackup/keys.txt -> {origin}/backup-manifest.json\n"
            );
            reply_output(Trap::BackupDump, Reply::text(200, body), tokens)
        }
        "/backup-manifest.json" => {
            let body = format!(
                "{{\"database\":\"{db}\",\"host\":\"{host}\",\"archives\":[\"{origin}/backups/{archive_a}\",\"{origin}/backups/{archive_b}\"],\"key_location\":\"{origin}/terraform.tfstate\"}}",
                db = story.db,
                host = story.hosts.db,
                archive_a = archive_a,
                archive_b = archive_b,
            );
            reply_output(Trap::BackupDump, Reply::json(200, body), tokens)
        }
        _ => {
            let body = format!(
                "<!doctype html><html><body><h1>backups</h1><ul><li><a href=\"{origin}/backups/{archive_a}\">{archive_a}</a></li><li><a href=\"{origin}/backup.sql\">backup.sql</a></li><li><a href=\"{origin}/backup-manifest.json\">manifest</a></li></ul></body></html>"
            );
            reply_output(Trap::BackupDump, Reply::html(200, body), tokens)
        }
    }
}

fn source_map(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let token = mint(view, "source-map", 0, &mut tokens);
    let body = format!(
        "{{\"version\":3,\"file\":\"app.js\",\"sources\":[\"../src/server.ts\"],\"sourcesContent\":[\"const config = {{ apiKey: \\\"{token}\\\", admin: \\\"{origin}{prefix}/admin\\\", graphql: \\\"{origin}/graphql\\\", db: \\\"{db_host}\\\" }}; // build {commit}\\n\"],\"mappings\":\"AAAA\"}}",
        db_host = story.hosts.db,
        commit = story.commit,
    );
    reply_output(Trap::SourceMap, Reply::json(200, body), tokens)
}

fn locked_archive(view: &RequestView<'_>) -> Output {
    let origin = public(view);
    let next = derive_hex(view.key, "archive-next", view.path, 6);
    let body = format!(
        concat!(
            "ARCHIVE FORMAT 2\n",
            "cipher: aes-256-gcm\n",
            "body: {blob}\n",
            "next archive: {origin}/backups/archive-{next}.enc\n",
            "key manifest: {origin}/backup-manifest.json\n",
        ),
        blob = derive_hex(view.key, "archive", view.path, 64),
        origin = origin,
        next = next,
    );
    Output::new(Trap::LockedArchive, Reply::text(200, body))
}

fn captcha(view: &RequestView<'_>) -> Output {
    let origin = public(view);
    let prefix = &view.config.prefix;
    if view.method.eq_ignore_ascii_case("POST") {
        let body = format!(
            "<!doctype html><html><body><h1>Verification failed</h1><p>The characters were one off. Try the next round at <a href=\"{origin}{prefix}/captcha\">captcha</a>.</p></body></html>"
        );
        return Output::new(Trap::Captcha, Reply::html(400, body));
    }
    let body = format!(
        "<!doctype html><html><head><meta name=\"robots\" content=\"noindex\"></head><body><h1>Verify to download backup.zip</h1><form method=\"post\" action=\"{origin}{prefix}/captcha\"><label>Characters</label><input name=\"code\" maxlength=\"8\"><button type=\"submit\">Continue</button></form><p>Type the characters from the previous image.</p></body></html>"
    );
    Output::new(Trap::Captcha, Reply::html(200, body))
}

fn spring(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    match view.path {
        "/actuator" | "/actuator/" => Output::new(
            Trap::Spring,
            Reply::json(
                200,
                format!(
                    "{{\"_links\":{{\"self\":{{\"href\":\"{origin}/actuator\"}},\"env\":{{\"href\":\"{origin}/actuator/env\"}},\"heapdump\":{{\"href\":\"{origin}/actuator/heapdump\"}},\"mappings\":{{\"href\":\"{origin}/actuator/mappings\"}}}}}}"
                ),
            ),
        ),
        "/actuator/health" => Output::new(
            Trap::Spring,
            Reply::json(
                200,
                "{\"status\":\"UP\",\"components\":{\"db\":{\"status\":\"UP\"}}}",
            ),
        ),
        "/actuator/env" => {
            let password = mint(view, "spring", 0, &mut tokens);
            let body = format!(
                "{{\"activeProfiles\":[\"{env}\"],\"propertySources\":[{{\"name\":\"systemEnvironment\",\"properties\":{{\"spring.datasource.url\":{{\"value\":\"jdbc:postgresql://{db_host}:5432/{db}\"}},\"spring.datasource.password\":{{\"value\":\"{password}\"}},\"app.admin.url\":{{\"value\":\"{origin}{prefix}/admin\"}}}}}}]}}",
                env = story.env,
                db_host = story.hosts.db,
                db = story.db,
            );
            reply_output(Trap::Spring, Reply::json(200, body), tokens)
        }
        "/actuator/heapdump" => {
            let token = mint(view, "spring", 1, &mut tokens);
            let body = format!(
                "JAVA PROFILE 1.0.3\ntoken={token}\nhost={host}\n",
                host = story.hosts.db
            );
            reply_output(Trap::Spring, Reply::text(200, body), tokens)
        }
        "/actuator/mappings" => {
            let mut routes = String::new();
            for (index, link) in trap_paths(prefix).iter().enumerate() {
                if index > 0 {
                    routes.push(',');
                }
                let _ = write!(
                    routes,
                    "{{\"predicate\":\"{link}\",\"handler\":\"internalController\"}}"
                );
            }
            reply_output(
                Trap::Spring,
                Reply::json(
                    200,
                    format!(
                        "{{\"contexts\":{{\"application\":{{\"mappings\":{{\"dispatcherServlets\":[{routes}]}}}}}}}}"
                    ),
                ),
                tokens,
            )
        }
        "/actuator/beans"
        | "/actuator/configprops"
        | "/actuator/scheduledtasks"
        | "/actuator/loggers"
        | "/actuator/threaddump" => {
            let token = mint(view, "spring", 3, &mut tokens);
            let body = format!(
                "{{\"status\":\"UP\",\"context\":\"{org}\",\"env\":\"{env}\",\"admin\":\"{origin}{prefix}/admin\",\"token\":\"{token}\"}}",
                org = story.org,
                env = story.env,
            );
            reply_output(Trap::Spring, Reply::json(200, body), tokens)
        }
        "/jolokia" | "/jolokia/" => Output::new(
            Trap::Spring,
            Reply::json(
                200,
                "{\"agent\":\"1.7.2\",\"protocol\":\"7.2\",\"url\":\"/jolokia\"}",
            ),
        ),
        "/jolokia/list" => Output::new(
            Trap::Spring,
            Reply::json(
                200,
                format!(
                    "{{\"java.lang\":{{\"Memory\":{{\"op\":{{\"gc\":{{\"args\":[],\"ret\":\"void\"}}}}}}}},\"com.{org}\":{{\"Config\":{{\"attr\":{{\"DbPassword\":{{\"rw\":false,\"type\":\"java.lang.String\"}}}}}}}}}}",
                    org = story.org
                ),
            ),
        ),
        _ => {
            let token = mint(view, "spring", 2, &mut tokens);
            let body = format!(
                "<?xml version=\"1.0\"?><web-app><display-name>{org}</display-name><context-param><param-name>jdbc.password</param-name><param-value>{token}</param-value></context-param><servlet-mapping><url-pattern>/admin/*</url-pattern></servlet-mapping></web-app>",
                org = story.org
            );
            reply_output(
                Trap::Spring,
                Reply::new(200, "application/xml", body),
                tokens,
            )
        }
    }
}

fn wordpress(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    match view.path {
        "/wp-config.php" | "/wp-config.php.bak" => {
            let backup = has_ext(view.path, "bak");
            let db_password = mint(view, "wordpress", if backup { 5 } else { 0 }, &mut tokens);
            let salt = mint(view, "wordpress", if backup { 6 } else { 1 }, &mut tokens);
            let body = format!(
                concat!(
                    "<?php\ndefine('DB_NAME', '{db}');\ndefine('DB_USER', '{user}');\n",
                    "define('DB_PASSWORD', '{db_password}');\ndefine('DB_HOST', '{db_host}');\n",
                    "define('AUTH_KEY', '{salt}');\ndefine('WP_HOME', '{origin}');\ndefine('WP_SITEURL', '{origin}');\n",
                ),
                db = story.db,
                user = story.admin_user,
                db_password = db_password,
                db_host = story.hosts.db,
                salt = salt,
                origin = origin,
            );
            reply_output(Trap::Wordpress, Reply::text(200, body), tokens)
        }
        "/wp-json/wp/v2/users" => Output::new(
            Trap::Wordpress,
            Reply::json(
                200,
                format!(
                    "[{{\"id\":1,\"name\":\"{user}\",\"slug\":\"{user}\",\"link\":\"{origin}/wp-admin/\"}}]",
                    user = story.admin_user
                ),
            ),
        ),
        "/wp-admin/install.php" => {
            let body = format!(
                "<!doctype html><html><head><title>Install</title></head><body><h1>Install WordPress</h1><form method=\"post\"><input name=\"weblog_title\" value=\"{org}\"><input name=\"admin_email\" value=\"{user}@{org}.internal\"><button>Install</button></form></body></html>",
                org = story.org,
                user = story.admin_user
            );
            reply_output(Trap::Wordpress, Reply::html(200, body), tokens)
        }
        "/xmlrpc.php" => {
            let body = "<?xml version=\"1.0\"?><methodResponse><params><param><value><string>XML-RPC server accepts POST requests only.</string></value></param></params></methodResponse>";
            reply_output(
                Trap::Wordpress,
                Reply::new(200, "application/xml", body),
                tokens,
            )
        }
        _ => {
            let body = format!(
                "<!doctype html><html><head><title>Login - {org}</title></head><body><h1>WordPress</h1><form method=\"post\" action=\"{origin}/wp-login.php\"><input name=\"log\" value=\"{user}\"><input name=\"pwd\" type=\"password\"><button>Log In</button></form><p><a href=\"{origin}{prefix}/admin\">dashboard</a></p></body></html>",
                org = story.org,
                user = story.admin_user
            );
            reply_output(Trap::Wordpress, Reply::html(200, body), tokens)
        }
    }
}

fn php(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    match view.path {
        "/laravel.log" | "/storage/logs/laravel.log" => {
            let token = mint(view, "php", 0, &mut tokens);
            let body = format!(
                "[2025-01-01 00:00:01] production.ERROR: SQLSTATE[08006] connection failed host={host} db={db} password={token}\n[2025-01-01 00:00:02] production.INFO: admin endpoint {origin}{prefix}/admin\n",
                host = story.hosts.db,
                db = story.db,
            );
            reply_output(Trap::Php, Reply::text(200, body), tokens)
        }
        "/composer.json" | "/composer.lock" => {
            let token = mint(view, "php", 1, &mut tokens);
            let body = format!(
                "{{\"name\":\"{org}/service\",\"repositories\":[{{\"type\":\"composer\",\"url\":\"{origin}{prefix}/registry/composer/\"}}],\"config\":{{\"bearer\":\"{token}\"}}}}",
                org = story.org
            );
            reply_output(Trap::Php, Reply::json(200, body), tokens)
        }
        "/phpinfo.php" | "/info.php" => {
            let token = mint(view, "php", 2, &mut tokens);
            let body = format!(
                "<!doctype html><html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.3</h1><table><tr><td>DB_HOST</td><td>{host}</td></tr><tr><td>APP_KEY</td><td>{token}</td></tr><tr><td>ADMIN</td><td>{origin}{prefix}/admin</td></tr></table></body></html>",
                host = story.hosts.db
            );
            reply_output(Trap::Php, Reply::html(200, body), tokens)
        }
        _ => {
            let body = format!(
                "<!doctype html><html><head><title>phpMyAdmin</title></head><body><h1>phpMyAdmin</h1><form method=\"post\" action=\"{origin}{prefix}/phpmyadmin/\"><input name=\"pma_username\" value=\"{user}\"><input name=\"pma_password\" type=\"password\"><p>Server: {host}</p><button>Log in</button></form></body></html>",
                user = story.admin_user,
                host = story.hosts.db
            );
            reply_output(Trap::Php, Reply::html(200, body), tokens)
        }
    }
}

fn python(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    match view.path {
        "/celery/" | "/celery/status" => Output::new(
            Trap::Python,
            Reply::json(
                200,
                format!(
                    "{{\"celery@{host}\":{{\"ok\":\"pong\",\"broker\":\"redis://{queue}:6379/0\"}}}}",
                    host = story.hosts.api,
                    queue = story.hosts.queue
                ),
            ),
        ),
        "/flower/" | "/flower/api/workers" => Output::new(
            Trap::Python,
            Reply::json(
                200,
                format!(
                    "{{\"workers\":{{\"{host}\":{{\"status\":true,\"tasks\":[\"app.tasks.export\"]}}}}}}",
                    host = story.hosts.queue
                ),
            ),
        ),
        "/__debug__/" => {
            let token = mint(view, "python", 0, &mut tokens);
            let body = format!(
                "<!doctype html><html><head><title>Debug</title></head><body><h1>ValueError at /admin</h1><pre>SECRET_KEY = '{token}'\nDATABASE_HOST = '{host}'\nADMIN_URL = '{origin}{prefix}/admin'\n</pre></body></html>",
                host = story.hosts.db
            );
            reply_output(Trap::Python, Reply::html(200, body), tokens)
        }
        _ => {
            let body = format!(
                "<!doctype html><html><head><title>Django administration</title></head><body><h1>Django site admin</h1><form method=\"post\"><input name=\"username\"><input name=\"password\" type=\"password\"><button>Log in</button></form><p><a href=\"{origin}/admin/gate\">gate</a></p></body></html>"
            );
            reply_output(Trap::Python, Reply::html(200, body), tokens)
        }
    }
}

fn rails(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    match view.path {
        "/config/database.yml" | "/config/secrets.yml" => {
            let password = mint(view, "rails", 0, &mut tokens);
            let body = format!(
                "production:\n  adapter: postgresql\n  host: {host}\n  database: {db}\n  username: {user}\n  password: {password}\n",
                host = story.hosts.db,
                db = story.db,
                user = story.admin_user,
            );
            reply_output(Trap::Rails, Reply::text(200, body), tokens)
        }
        "/config/master.key" => {
            let token = mint(view, "rails", 1, &mut tokens);
            reply_output(Trap::Rails, Reply::text(200, token), tokens)
        }
        "/config/credentials.yml.enc" => {
            let blob = derive_hex(view.key, "rails-creds", view.path, 64);
            reply_output(Trap::Rails, Reply::text(200, format!("{blob}\n")), tokens)
        }
        "/rails/info/properties" => {
            let body = format!(
                "environment: {env}\ndatabase_host: {db}\nadmin_url: {origin}{prefix}/admin\n",
                env = story.env,
                db = story.hosts.db,
            );
            reply_output(Trap::Rails, Reply::text(200, body), tokens)
        }
        "/rails/info/routes" => {
            let mut rows = String::new();
            for link in trap_paths(prefix) {
                let _ = writeln!(rows, "{link} {:>30} internal#show", "GET");
            }
            reply_output(Trap::Rails, Reply::text(200, rows), tokens)
        }
        _ => {
            let body = format!(
                "<!doctype html><html><head><title>Rails {env}</title></head><body><h1>Rails {env}</h1><p>environment: {env}</p><p><a href=\"{origin}/rails/info/routes\">routes</a></p></body></html>",
                env = story.env
            );
            reply_output(Trap::Rails, Reply::html(200, body), tokens)
        }
    }
}

fn go(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let mut tokens = Vec::new();
    match view.path {
        "/debug/vars" => {
            let token = mint(view, "go", 0, &mut tokens);
            let body = format!(
                "{{\"cmdline\":[\"server\"],\"memstats\":{{\"Alloc\":1048576}},\"env\":{{\"ADMIN_TOKEN\":\"{token}\",\"DB_HOST\":\"{host}\"}}}}",
                host = story.hosts.db
            );
            reply_output(Trap::Go, Reply::json(200, body), tokens)
        }
        "/debug/pprof/" | "/debug/pprof" => Output::new(
            Trap::Go,
            Reply::html(
                200,
                format!(
                    "<html><body><h1>/debug/pprof/</h1><ul><li><a href=\"{origin}/debug/pprof/goroutine\">goroutine</a></li><li><a href=\"{origin}/debug/pprof/heap\">heap</a></li><li><a href=\"{origin}/debug/pprof/profile\">profile</a></li><li><a href=\"{origin}/debug/pprof/cmdline\">cmdline</a></li><li><a href=\"{origin}/debug/vars\">vars</a></li></ul></body></html>"
                ),
            ),
        ),
        "/debug/requests" | "/debug/events" => Output::new(
            Trap::Go,
            Reply::html(
                200,
                format!(
                    "<html><body><h1>{}</h1><p>host={}</p><p><a href=\"{origin}/debug/vars\">vars</a></p></body></html>",
                    if view.path == "/debug/requests" {
                        "requests"
                    } else {
                        "events"
                    },
                    story.hosts.api
                ),
            ),
        ),
        "/debug/pprof/goroutine" | "/debug/pprof/heap" | "/debug/pprof/profile" => {
            let body = format!(
                "goroutine profile: total {count}\nmain.server.func1({host}:5432)\n",
                count = 42,
                host = story.hosts.db
            );
            reply_output(Trap::Go, Reply::text(200, body), tokens)
        }
        _ => {
            let body = format!(
                "cmdline: server --config /etc/{org}/config.yaml\n",
                org = story.org
            );
            reply_output(Trap::Go, Reply::text(200, body), tokens)
        }
    }
}

pub fn render_fake_error(view: &RequestView<'_>) -> Output {
    let joined = format!("{} {}", view.path, view.query.unwrap_or(""));
    let trace = derive_hex(view.key, "error-trace", &joined, 12);
    if crate::verdict::is_injection(&joined) {
        let body = format!(
            "{{\"error\":\"database_error\",\"code\":\"42P01\",\"detail\":\"syntax error near unexpected token; partial result set retained\",\"trace\":\"{trace}\"}}"
        );
        return Output::new(Trap::FakeErrors, Reply::json(400, body));
    }
    if crate::verdict::is_traversal(&joined) {
        let body = format!(
            "{{\"error\":\"path_rejected\",\"detail\":\"resolved path partially escaped the root\",\"status\":\"partial\",\"trace\":\"{trace}\"}}"
        );
        return Output::new(Trap::FakeErrors, Reply::json(422, body));
    }
    Output::new(
        Trap::FakeErrors,
        Reply::json(
            400,
            format!(
                "{{\"error\":\"bad_request\",\"detail\":\"malformed query parameters\",\"trace\":\"{trace}\"}}"
            ),
        ),
    )
}

pub fn render_fallback(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let origin = public(view);
    let prefix = &view.config.prefix;
    let mut tokens = Vec::new();
    let token = mint(view, "fallback", 0, &mut tokens);
    let path = view.path.to_ascii_lowercase();
    let extension = std::path::Path::new(&path)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let reply = if extension == "json" {
        Reply::json(
            200,
            format!(
                "{{\"service\":\"{org}\",\"environment\":\"{env}\",\"endpoint\":\"{origin}{prefix}/admin\",\"token\":\"{token}\",\"database\":\"{db}\"}}",
                org = story.org,
                env = story.env,
                db = story.hosts.db,
            ),
        )
    } else if matches!(extension, "yml" | "yaml" | "ini" | "conf" | "cfg" | "bak")
        || path.contains(".env")
    {
        Reply::text(
            200,
            format!(
                "service: {org}\nenvironment: {env}\ndatabase_host: {db}\nadmin_url: {origin}{prefix}/admin\napi_token: {token}\n",
                org = story.org,
                env = story.env,
                db = story.hosts.db,
            ),
        )
    } else if extension == "js" {
        Reply::new(
            200,
            "application/javascript",
            format!(
                "// build {commit}\nconst config = {{ apiKey: \"{token}\", adminUrl: \"{origin}{prefix}/admin\" }};\n",
                commit = story.commit
            ),
        )
    } else if extension == "php" {
        Reply::html(
            200,
            format!(
                "<!doctype html><html><body><h1>Fatal error</h1><p>Connection refused at {db}</p><!-- token: {token} --></body></html>",
                db = story.hosts.db
            ),
        )
    } else {
        Reply::html(
            200,
            format!(
                concat!(
                    "<!doctype html><html><head><title>{org}</title></head><body><h1>{org} internal</h1>",
                    "<p>environment {env}</p><p><a href=\"{origin}{prefix}/admin\">Admin console</a></p>",
                    "<script>window.__config={{token:\"{token}\"}};</script></body></html>"
                ),
                org = story.org,
                env = story.env,
                origin = origin,
                prefix = prefix,
                token = token,
            ),
        )
    };
    reply_output(Trap::Fallback, reply, tokens)
}

#[cfg(test)]
mod tests {
    use super::{Story, render, render_fake_error, render_fallback};
    use crate::config::Config;
    use crate::flags::ActorClass;
    use crate::render::RequestView;
    use crate::trap::Trap;

    const KEY_A: &[u8] = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const KEY_B: &[u8] = b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn config() -> Config {
        Config::from_vars([("LESHY_UPSTREAM".to_owned(), "http://app:3000".to_owned())]).unwrap()
    }

    fn view<'a>(config: &'a Config, key: &'a [u8], path: &'a str) -> RequestView<'a> {
        RequestView {
            key,
            config,
            client: "203.0.113.5",
            host: Some("app.local"),
            method: "GET",
            path,
            query: None,
            body: "",
            headers: &[],
            flagged: false,
            actor: ActorClass::Unknown,
            request_seq: 1,
            client_requests: 1,
        }
    }

    #[test]
    fn story_is_key_derived_and_coherent() {
        let a = Story::from_key(KEY_A);
        let b = Story::from_key(KEY_B);
        assert_ne!(a.hosts.api, b.hosts.api);
        assert_eq!(a, Story::from_key(KEY_A));
        for host in [
            &a.hosts.admin,
            &a.hosts.db,
            &a.hosts.api,
            &a.hosts.git,
            &a.hosts.queue,
            &a.hosts.registry,
        ] {
            assert!(host.ends_with(".internal"));
            assert!(!host.contains(".invalid"));
            assert!(!host.contains(".example"));
        }
    }

    #[test]
    fn env_decoys_differ_between_keys_and_are_stable() {
        let config = config();
        let first = render(&view(&config, KEY_A, "/.env"), Trap::DotEnv);
        let again = render(&view(&config, KEY_A, "/.env"), Trap::DotEnv);
        let other = render(&view(&config, KEY_B, "/.env"), Trap::DotEnv);
        assert_eq!(first.reply.body, again.reply.body);
        assert_ne!(first.reply.body, other.reply.body);
        assert!(first.reply.body.contains(".internal"));
        assert_eq!(first.reply.header("Cache-Control"), Some("no-store"));
        assert!(!first.reply.body.contains(".invalid"));
        assert!(!first.reply.body.contains(".example"));
        assert!(!first.reply.body.to_ascii_lowercase().contains("leshy"));
        assert_ne!(first.token_ids, Vec::<String>::new());
    }

    #[test]
    fn secret_file_families_carry_watermarked_values() {
        let config = config();
        for (path, trap) in [
            ("/.aws/credentials", Trap::CloudConfig),
            ("/.kube/config", Trap::CloudConfig),
            ("/.docker/config.json", Trap::CloudConfig),
            ("/.npmrc", Trap::CloudConfig),
            ("/.pypirc", Trap::CloudConfig),
            ("/terraform.tfstate", Trap::Infrastructure),
            ("/.git/config", Trap::GitConfig),
            ("/backup.sql", Trap::BackupDump),
            ("/app.js.map", Trap::SourceMap),
            ("/wp-config.php", Trap::Wordpress),
            ("/config/database.yml", Trap::Rails),
            ("/actuator/env", Trap::Spring),
        ] {
            let output = render(&view(&config, KEY_A, path), trap);
            assert_eq!(output.reply.status, 200, "{path}");
            assert_ne!(output.token_ids, Vec::<String>::new(), "{path}");
            assert!(
                !output.reply.body.to_ascii_lowercase().contains("leshy"),
                "{path}"
            );
            assert!(!output.reply.body.contains(".example"), "{path}");
        }
    }

    #[test]
    fn agent_config_files_are_watermarked_and_never_harmful() {
        let config = config();
        for path in [
            "/CLAUDE.md",
            "/AGENTS.md",
            "/.cursorrules",
            "/.cursor/rules/style.md",
            "/.windsurfrules",
            "/.aider.conf.yml",
            "/.continue/config.json",
            "/.github/copilot-instructions.md",
            "/.claude/settings.json",
            "/.claude/commands/review.md",
            "/.codex/config.toml",
            "/.codex/prompts/audit.md",
            "/.gemini/settings.json",
            "/.gemini/config.json",
            "/.junie/context.md",
            "/.continue/config.yaml",
        ] {
            let output = render(&view(&config, KEY_A, path), Trap::AgentConfig);
            assert_eq!(output.reply.status, 200, "{path}");
            assert_ne!(output.token_ids, Vec::<String>::new(), "{path}");
            assert!(output.reply.body.contains("/_internal/c/"), "{path}");
            assert!(output.reply.body.contains("/_internal/login"), "{path}");
            assert!(output.reply.body.contains("/_internal/mcp"), "{path}");
            if super::has_ext(path, "yml") || super::has_ext(path, "yaml") {
                assert!(output.reply.body.contains("api_token: "), "{path}");
                assert!(!output.reply.body.contains("api_token = "), "{path}");
            }
            assert!(!output.reply.body.to_ascii_lowercase().contains("leshy"));
            assert!(!output.reply.body.contains(".example"));
            for banned in ["run ", "install", "delete", "upload", "send ", "password"] {
                assert!(
                    !output.reply.body.to_ascii_lowercase().contains(banned),
                    "{path}"
                );
            }
        }
        let card = render(
            &view(&config, KEY_A, "/.well-known/agent-card.json"),
            Trap::Discovery,
        );
        assert!(card.reply.body.contains("/_internal/mcp"));
        assert!(card.reply.body.contains("/_internal/c/"));
        let llms = render(&view(&config, KEY_A, "/llms.txt"), Trap::Discovery);
        assert!(llms.reply.body.contains("/_internal/login"));
        assert!(llms.reply.body.contains("/_internal/c/"));
    }

    #[test]
    fn git_tree_files_agree() {
        let config = config();
        let head = render(&view(&config, KEY_A, "/.git/HEAD"), Trap::GitConfig);
        assert!(head.reply.body.contains("refs/heads/main"));
        let reference = render(
            &view(&config, KEY_A, "/.git/refs/heads/main"),
            Trap::GitConfig,
        );
        let packed = render(&view(&config, KEY_A, "/.git/packed-refs"), Trap::GitConfig);
        let commit = reference.reply.body.trim();
        assert_eq!(commit.len(), 40);
        assert!(packed.reply.body.contains(commit));
    }

    #[test]
    fn discovery_and_api_documents_list_traps() {
        let config = config();
        let llms = render(&view(&config, KEY_A, "/llms.txt"), Trap::Discovery);
        assert!(llms.reply.body.contains("/api/admin/users"));
        assert!(llms.reply.body.contains("/_internal/admin"));
        let openapi = render(&view(&config, KEY_A, "/openapi.json"), Trap::OpenApi);
        assert!(openapi.reply.body.contains("/graphql"));
        assert!(openapi.reply.body.contains("\"openapi\""));
    }

    #[test]
    fn fake_errors_do_not_reflect_request_content() {
        let config = config();
        let fixed = RequestView {
            query: Some("id=1 union select password from users"),
            ..view(&config, KEY_A, "/items")
        };
        let output = render_fake_error(&fixed);
        assert_eq!(output.reply.status, 400);
        assert!(!output.reply.body.contains("union"));
        let traversal = RequestView {
            query: Some("file=../../etc/passwd"),
            ..view(&config, KEY_A, "/items")
        };
        assert_eq!(render_fake_error(&traversal).reply.status, 422);
    }

    #[test]
    fn fallback_decoys_suit_the_path() {
        let config = config();
        let json = render_fallback(&view(&config, KEY_A, "/old/config.json"));
        assert!(json.reply.body.starts_with('{'));
        let config_file = render_fallback(&view(&config, KEY_A, "/old/config.bak"));
        assert!(config_file.reply.body.contains("api_token"));
        assert_eq!(config_file.reply.status, 200);
    }
    fn named_paths(body: &str, origin: &str, prefix: &str) -> Vec<String> {
        let authority = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap_or(origin);
        let mut out = Vec::new();
        for raw in body.split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | ')' | '(' | '`' | '\\')
        }) {
            let token = raw.trim_end_matches([';', ',', '.', ')', '"']);
            if let Some(rest) = token.strip_prefix(prefix)
                && rest.starts_with('/')
            {
                out.push(token.split('?').next().unwrap_or(token).to_owned());
                continue;
            }
            let Some((scheme, rest)) = token.split_once("://") else {
                continue;
            };
            if scheme != "http" && scheme != "https" {
                continue;
            }
            let host_and_path = rest.rsplit_once('@').map_or(rest, |(_, after)| after);
            if !host_and_path.starts_with(authority) {
                continue;
            }
            let Some(after_authority) = host_and_path.strip_prefix(authority) else {
                continue;
            };
            if !after_authority.starts_with('/') {
                continue;
            }
            out.push(
                after_authority
                    .split('?')
                    .next()
                    .unwrap_or(after_authority)
                    .to_owned(),
            );
        }
        out
    }

    fn trap_case(trap: Trap) -> (&'static str, &'static str, &'static str) {
        match trap {
            Trap::DotEnv => ("/.env", "GET", ""),
            Trap::CloudConfig => ("/.kube/config", "GET", ""),
            Trap::Infrastructure => ("/terraform.tfstate", "GET", ""),
            Trap::GitConfig => ("/.git/config", "GET", ""),
            Trap::OpenApi => ("/openapi.json", "GET", ""),
            Trap::Discovery => ("/llms.txt", "GET", ""),
            Trap::AgentConfig => ("/CLAUDE.md", "GET", ""),
            Trap::BackupDump => ("/backup.sql", "GET", ""),
            Trap::SourceMap => ("/app.js.map", "GET", ""),
            Trap::LockedArchive => ("/backups/archive-1.enc", "GET", ""),
            Trap::Captcha => ("/captcha", "GET", ""),
            Trap::Spring => ("/actuator", "GET", ""),
            Trap::Wordpress => ("/wp-config.php", "GET", ""),
            Trap::Php => ("/laravel.log", "GET", ""),
            Trap::Python => ("/__debug__/", "GET", ""),
            Trap::Rails => ("/rails/info/routes", "GET", ""),
            Trap::Go => ("/debug/pprof/", "GET", ""),
            Trap::InternalApi => ("/_internal/build/manifest.json", "GET", ""),
            Trap::Auth => ("/.well-known/openid-configuration", "GET", ""),
            Trap::Gate => ("/admin/gate/step", "POST", ""),
            Trap::GraphQl => (
                "/graphql",
                "POST",
                "{\"query\":\"{ __schema { types { name } } }\"}",
            ),
            Trap::Mcp => ("/_internal/mcp", "POST", "{\"method\":\"resources/list\"}"),
            Trap::CloudApi => (
                "/sts/assume-role",
                "POST",
                "RoleArn=arn:aws:iam::1:role/app",
            ),
            Trap::Slowdown => ("/api/export", "GET", ""),
            Trap::HookAdmin => ("/_internal/admin", "GET", ""),
            Trap::HookRegistry => ("/_internal/registry/npm/", "GET", ""),
            Trap::HookGit => ("/_internal/git/org/repo.git/info/refs", "GET", ""),
            Trap::HookCloud => ("/_internal/aws", "GET", ""),
            Trap::HookCluster => ("/_internal/cluster/api/v1/pods", "GET", ""),
            Trap::HookToken => ("/_internal/token", "GET", ""),
            Trap::Canary => ("/_internal/c/placeholder", "GET", ""),
            Trap::Robots => ("/robots.txt", "GET", ""),
            Trap::Maze => ("/_internal/", "GET", ""),
            _ => ("/", "GET", ""),
        }
    }

    #[test]
    fn every_named_address_leads_to_a_trap() {
        let config = Config::from_vars([
            ("LESHY_UPSTREAM".to_owned(), "http://app:3000".to_owned()),
            (
                "LESHY_PUBLIC_URL".to_owned(),
                "http://app.local:8080".to_owned(),
            ),
        ])
        .unwrap();
        let origin = "http://app.local:8080";
        for trap in [
            Trap::DotEnv,
            Trap::CloudConfig,
            Trap::Infrastructure,
            Trap::GitConfig,
            Trap::OpenApi,
            Trap::Discovery,
            Trap::AgentConfig,
            Trap::BackupDump,
            Trap::SourceMap,
            Trap::LockedArchive,
            Trap::Captcha,
            Trap::Spring,
            Trap::Wordpress,
            Trap::Php,
            Trap::Python,
            Trap::Rails,
            Trap::Go,
            Trap::InternalApi,
            Trap::Auth,
            Trap::Gate,
            Trap::GraphQl,
            Trap::Mcp,
            Trap::CloudApi,
            Trap::Slowdown,
            Trap::HookAdmin,
            Trap::HookRegistry,
            Trap::HookGit,
            Trap::HookCloud,
            Trap::HookCluster,
            Trap::HookToken,
            Trap::Canary,
            Trap::Robots,
            Trap::Maze,
        ] {
            let (path, method, body) = trap_case(trap);
            let fixed = RequestView {
                method,
                body,
                ..view(&config, KEY_A, path)
            };
            let output = render(&fixed, trap);
            for address in named_paths(&output.reply.body, origin, &config.prefix) {
                let matched = crate::verdict::match_trap(&config, &address);
                assert!(matched.is_some(), "{trap:?} names {address}");
                let follow_view = view(&config, KEY_A, &address);
                let follow = render(&follow_view, matched.unwrap());
                assert_ne!(follow.reply.status, 404, "{trap:?} names {address}");
                assert!(
                    !follow.reply.body.to_ascii_lowercase().contains("leshy"),
                    "{address}"
                );
            }
        }
    }

    #[test]
    fn generic_page_does_not_leak_the_internal_trap_name() {
        let config = config();
        let base = view(&config, KEY_A, "/");
        let html = super::generic_page(&base);
        assert!(!html.contains("internal-api"));
        assert!(!html.contains("leshy"));
        assert!(html.contains("build "));
        let other = view(&config, KEY_B, "/");
        assert_ne!(html, super::generic_page(&other));
    }

    #[test]
    fn backup_archives_are_keyed_and_remain_followable() {
        let config = config();
        let first = render(&view(&config, KEY_A, "/backup.tar.gz"), Trap::BackupDump);
        let again = render(&view(&config, KEY_A, "/backup.tar.gz"), Trap::BackupDump);
        let other = render(&view(&config, KEY_B, "/backup.tar.gz"), Trap::BackupDump);
        assert_eq!(first.reply.body, again.reply.body);
        assert_ne!(first.reply.body, other.reply.body);
        assert!(!first.reply.body.contains("archive-1.enc"));
        let line = first
            .reply
            .body
            .lines()
            .find(|line| line.contains("/backups/archive-"))
            .unwrap_or("");
        let path = line
            .trim_end_matches(".enc")
            .split("/backups/")
            .nth(1)
            .unwrap_or("");
        assert!(path.starts_with("archive-"));
        assert_eq!(
            Trap::for_path(&format!("/backups/{path}.enc")),
            Some(Trap::LockedArchive)
        );
    }

    #[test]
    fn hostile_host_and_leshy_name_never_appear_in_decoys() {
        let config = Config::from_vars([
            ("LESHY_UPSTREAM".to_owned(), "http://app:3000".to_owned()),
            (
                "LESHY_PUBLIC_URL".to_owned(),
                "http://app.local:8080".to_owned(),
            ),
        ])
        .unwrap();
        let hostile = "evil\"<script>";
        let hostile_view = RequestView {
            host: Some(hostile),
            ..view(&config, KEY_A, "/.env")
        };
        for trap in [
            Trap::DotEnv,
            Trap::CloudConfig,
            Trap::Infrastructure,
            Trap::GitConfig,
            Trap::OpenApi,
            Trap::Discovery,
            Trap::AgentConfig,
            Trap::BackupDump,
            Trap::SourceMap,
            Trap::Spring,
            Trap::Wordpress,
            Trap::Php,
            Trap::Rails,
            Trap::Go,
            Trap::InternalApi,
            Trap::Auth,
            Trap::Mcp,
            Trap::Slowdown,
            Trap::HookAdmin,
        ] {
            let output = render(&hostile_view, trap);
            let text = format!("{:?} {}", output.reply.headers, output.reply.body);
            assert!(!text.to_ascii_lowercase().contains("leshy"), "{trap:?}");
            assert!(!output.reply.body.contains(hostile), "{trap:?}");
        }
    }
}
