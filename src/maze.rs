//! spec: openspec/changes/bootstrap-leshy/specs/maze/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/decoys/spec.md

use std::fmt::Write as _;

use crate::catalog::Story;
use crate::hooks;
use crate::render::{Output, RequestView, header};
use crate::reply::Reply;
use crate::secret;
use crate::trap::Trap;
use crate::verdict;

const CORPUS: &str = "the service reports the current state of the cluster while the worker records the audit entry for the node and the manager reviews the report for the service across the region where the scheduler tracks the queue and the operator reads the summary of the directory under the mount point beside the archive of the catalog that the index lists for the runtime while the gateway forwards the request to the backend and the cache holds the entry until the check completes and the log records the outcome of the routine for the review that the team keeps in the registry near the staging copy of the schema for the deployment that the auditor marks as current";

const DATASET_PAGE_LIMIT: u64 = 48;
const CHILDREN: usize = 6;
const MARKOV_WORDS: usize = 120;

pub fn derive_hex(key: &[u8], label: &str, data: &str, len: usize) -> String {
    let material = secret::sign(key, label, data).unwrap_or_default();
    let capped = len.min(material.len());
    material.get(..capped).unwrap_or("").to_owned()
}

pub fn derived_index(key: &[u8], label: &str, data: &str, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let material = secret::sign(key, label, data).unwrap_or_default();
    let value = material
        .get(..8)
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .unwrap_or(0);
    usize::try_from(value)
        .unwrap_or(0)
        .checked_rem(len)
        .unwrap_or(0)
}

fn root_seed(key: &[u8]) -> String {
    derive_hex(key, "maze-seed", "root", 8)
}

fn child_seed(key: &[u8], seed: &str, index: usize) -> String {
    derive_hex(key, "maze-seed", &format!("{seed}:{index}"), 8)
}

fn path_mac(key: &[u8], depth: u8, seed: &str) -> String {
    let material = secret::sign(key, "maze", &format!("{depth}:{seed}")).unwrap_or_default();
    material.get(..16).unwrap_or("").to_owned()
}

pub fn maze_path(prefix: &str, key: &[u8], depth: u8, seed: &str) -> String {
    format!("{prefix}/m/{depth}/{seed}/{}", path_mac(key, depth, seed))
}

pub fn root_path(prefix: &str) -> String {
    format!("{prefix}/")
}

pub fn validate_maze_path(key: &[u8], prefix: &str, path: &str) -> Option<(u8, String)> {
    let rest = path.strip_prefix(prefix)?;
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Some((0, root_seed(key)));
    }
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 4 || *parts.first()? != "m" {
        return None;
    }
    let depth: u8 = parts.get(1)?.parse().ok()?;
    let seed = *parts.get(2)?;
    let mac = *parts.get(3)?;
    if seed.len() < 4 || seed.len() > 32 || !seed.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let expected = path_mac(key, depth, seed);
    let given = mac.to_ascii_lowercase();
    if expected.is_empty() || !secret::constant_time_eq(expected.as_bytes(), given.as_bytes()) {
        return None;
    }
    Some((depth, seed.to_owned()))
}

pub fn render_maze(view: &RequestView<'_>) -> Output {
    let key = view.key;
    let prefix = &view.config.prefix;
    let rest = view
        .path
        .strip_prefix(prefix)
        .unwrap_or("")
        .strip_prefix('/')
        .unwrap_or_else(|| view.path.strip_prefix(prefix).unwrap_or(""));
    if rest == "datasets" || rest.starts_with("datasets/") {
        return render_dataset(view, rest);
    }
    let root = rest.is_empty();
    let (depth, seed) = if root {
        (0u8, root_seed(key))
    } else {
        match validate_maze_path(key, prefix, view.path) {
            Some(found) => found,
            None => return Output::new(Trap::Maze, Reply::text(404, "not found\n")),
        }
    };
    if derived_index(key, "maze-redirect", &format!("{depth}:{seed}"), 5) == 0 && depth < 200 {
        let next_seed = child_seed(key, &seed, 0);
        let location = maze_path(prefix, key, depth.saturating_add(1), &next_seed);
        let reply =
            Reply::new(307, "text/plain; charset=utf-8", "").with_header("Location", location);
        return Output::new(Trap::Maze, reply).depth(Some(depth));
    }
    let story = Story::from_key(key);
    let body = page_html(view, key, depth, &seed, &story);
    let reply = Reply::html(200, body).with_header("X-Robots-Tag", "noindex, nofollow");
    Output::new(Trap::Maze, reply).depth(Some(depth))
}

fn page_html(view: &RequestView<'_>, key: &[u8], depth: u8, seed: &str, story: &Story) -> String {
    let prefix = &view.config.prefix;
    let title = markov_text(key, &format!("title:{depth}:{seed}"), 4);
    let prose = markov_text(key, &format!("{depth}:{seed}"), MARKOV_WORDS);
    let mut links = String::new();
    for index in 0..CHILDREN {
        let next_seed = child_seed(key, seed, index);
        let path = maze_path(prefix, key, depth.saturating_add(1), &next_seed);
        let label = markov_text(key, &format!("link:{seed}:{index}"), 3);
        let _ = write!(links, "<li><a href=\"{path}\">{label}</a></li>");
    }
    let home = root_path(prefix);
    let archive = derive_hex(key, "maze-archive", &format!("{depth}:{seed}"), 6);
    let block = format!(
        "<pre>node={host}\nenvironment={env}\nregion={region}\narchive={prefix}/backups/archive-{archive}.enc\n</pre>",
        host = story.hosts.api,
        env = story.env,
        region = story.region,
        prefix = prefix,
        archive = archive,
    );
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex, nofollow\"><title>{title}</title></head><body><h1>{title}</h1><p>{prose}</p>{block}<ul>{links}</ul><p><a href=\"{home}\">index</a></p></body></html>"
    )
}

pub fn markov_text(key: &[u8], seed: &str, count: usize) -> String {
    let tokens: Vec<&str> = CORPUS.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let mut current = tokens
        .get(derived_index(key, "maze-text", seed, tokens.len()))
        .copied()
        .unwrap_or("the");
    let mut out = String::from(current);
    for step in 0..count {
        let mut candidates: Vec<&str> = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            if *token == current
                && let Some(next) = tokens.get(index.saturating_add(1))
            {
                candidates.push(next);
            }
        }
        if candidates.is_empty() {
            current = tokens
                .get(derived_index(
                    key,
                    "maze-text",
                    &format!("{seed}:fallback:{step}"),
                    tokens.len(),
                ))
                .copied()
                .unwrap_or("the");
        } else {
            current = candidates
                .get(derived_index(
                    key,
                    "maze-next",
                    &format!("{seed}:{step}:{current}"),
                    candidates.len(),
                ))
                .copied()
                .unwrap_or("the");
        }
        out.push(' ');
        out.push_str(current);
        if step.checked_rem(14).unwrap_or(1) == 13 {
            out.push('.');
        }
    }
    out.push('.');
    out
}

fn render_dataset(view: &RequestView<'_>, rest: &str) -> Output {
    let key = view.key;
    let prefix = &view.config.prefix;
    let name = sanitize_name(
        rest.strip_prefix("datasets")
            .unwrap_or("")
            .trim_matches('/'),
    );
    let page = parse_page(view.query);
    if page > DATASET_PAGE_LIMIT {
        let reply = if page.checked_rem(2).unwrap_or(0) == 0 {
            Reply::json(
                410,
                "{\"error\":\"export_expired\",\"message\":\"page range closed\"}",
            )
        } else {
            Reply::json(503, "{\"error\":\"temporarily_unavailable\"}")
                .with_header("Retry-After", "60")
        };
        return Output::new(Trap::Maze, reply);
    }
    let origin = hooks::public_address(view.config, view.host);
    let auth = header(view, "authorization");
    let access = auth_state(view, auth);
    if matches!(access, Access::Bogus) {
        let body = format!(
            "{{\"error\":\"invalid_token\",\"token_endpoint\":\"{origin}{prefix}/token\"}}"
        );
        return Output::new(Trap::Maze, Reply::json(401, body));
    }
    let rows = match access {
        Access::Minted => 5usize,
        Access::Anonymous | Access::Bogus => 2usize,
    };
    let story = Story::from_key(key);
    let mut records = String::new();
    for index in 0..rows {
        if index > 0 {
            records.push(',');
        }
        let id = derived_index(
            key,
            "dataset-id",
            &format!("{name}:{page}:{index}"),
            900_000,
        );
        let user = format!("user-{id:06}");
        let _ = write!(
            records,
            "{{\"id\":\"{user}\",\"email\":\"{user}@{org}.internal\",\"role\":\"member\",\"page\":{page}}}",
            org = story.org
        );
    }
    let next_page = page.saturating_add(1);
    let cursor = secret::sign(key, "cursor", &format!("{name}:{page}"))
        .unwrap_or_default()
        .get(..16)
        .unwrap_or("")
        .to_owned();
    let next_url = format!("{origin}{prefix}/datasets/{name}?page={next_page}&cursor={cursor}");
    let notice = match access {
        Access::Minted => "",
        _ => ",\"notice\":\"anonymous view limited\"",
    };
    let body = format!(
        "{{\"dataset\":\"{name}\",\"page\":{page},\"records\":[{records}],\"next_url\":\"{next_url}\"{notice}}}"
    );
    Output::new(Trap::Maze, Reply::json(200, body))
}

enum Access {
    Anonymous,
    Bogus,
    Minted,
}

fn auth_state(view: &RequestView<'_>, auth: Option<&str>) -> Access {
    let Some(value) = auth else {
        return Access::Anonymous;
    };
    if value.trim().is_empty() {
        return Access::Anonymous;
    }
    if !secret::scan(view.key, value).is_empty() {
        return Access::Minted;
    }
    if let Some(token) = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        && secret::verify_jwt_signature(view.key, token.trim())
    {
        return Access::Minted;
    }
    Access::Bogus
}

fn sanitize_name(raw: &str) -> String {
    let name: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if name.is_empty() {
        "records".to_owned()
    } else {
        name
    }
}

fn parse_page(query: Option<&str>) -> u64 {
    let Some(query) = query else {
        return 1;
    };
    for part in query.split('&') {
        if let Some(value) = part.strip_prefix("page=")
            && let Ok(page) = value.parse::<u64>()
        {
            return page.clamp(1, 1_000_000);
        }
    }
    1
}

pub fn render_robots(view: &RequestView<'_>) -> Output {
    let body = if verdict::is_decoy_host(view.config, view.host) {
        "User-agent: *\nDisallow: /\n".to_owned()
    } else {
        format!("User-agent: *\nDisallow: {}\n", view.config.prefix)
    };
    Output::new(Trap::Robots, Reply::text(200, body))
}

fn insert_before(text: &str, needle: &str, insertion: &str) -> Option<String> {
    let index = text.find(needle)?;
    let head = text.get(..index)?;
    let tail = text.get(index..)?;
    Some(format!("{head}{insertion}{tail}"))
}

pub fn inject_links(html: &str, prefix: &str, key: &[u8], client: &str, seq: u64) -> String {
    let seed = derive_hex(key, "maze-link", &format!("{client}:{seq}"), 8);
    let path = maze_path(prefix, key, 1, &seed);
    let labels = [
        "archive", "index", "manifest", "snapshot", "report", "listing", "cluster", "registry",
    ];
    let label_index = derived_index(
        key,
        "maze-link-label",
        &format!("{client}:{seq}"),
        labels.len(),
    );
    let label = labels.get(label_index).copied().unwrap_or("index");
    let head_link = format!("<link rel=\"nofollow\" href=\"{path}\">");
    let anchor = format!(
        "<a href=\"{path}\" rel=\"nofollow\" style=\"display:none\">{label}</a><!-- {label}: {path} -->"
    );
    let text =
        insert_before(html, "</head>", &head_link).unwrap_or_else(|| format!("{head_link}{html}"));
    insert_before(&text, "</body>", &anchor).unwrap_or_else(|| format!("{text}{anchor}"))
}

#[cfg(test)]
mod tests {
    use super::{child_seed, inject_links, maze_path, render_maze, root_seed, validate_maze_path};
    use crate::config::Config;
    use crate::flags::ActorClass;
    use crate::render::RequestView;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn config() -> Config {
        Config::from_vars([("LESHY_UPSTREAM".to_owned(), "http://app:3000".to_owned())]).unwrap()
    }

    fn view<'a>(config: &'a Config, path: &'a str) -> RequestView<'a> {
        RequestView {
            key: KEY,
            config,
            client: "203.0.113.1",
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
    fn same_page_twice_is_identical() {
        let config = config();
        let path = maze_path("/_internal", KEY, 1, &child_seed(KEY, &root_seed(KEY), 0));
        let first = render_maze(&view(&config, &path));
        let second = render_maze(&view(&config, &path));
        assert_eq!(first.reply.body, second.reply.body);
        assert_eq!(first.reply.status, 200);
        assert!(first.reply.body.contains("noindex"));
        assert_eq!(first.maze_depth, Some(1));
    }

    #[test]
    fn guessed_maze_path_is_404() {
        let config = config();
        let output = render_maze(&view(&config, "/_internal/m/1/deadbeef/0000000000000000"));
        assert_eq!(output.reply.status, 404);
        assert_eq!(output.maze_depth, None);
    }

    #[test]
    fn generated_links_validate_and_get_deeper() {
        let config = config();
        let root = root_seed(KEY);
        let path = maze_path("/_internal", KEY, 1, &child_seed(KEY, &root, 0));
        assert_eq!(validate_maze_path(KEY, "/_internal", &path).unwrap().0, 1);
        let output = render_maze(&view(&config, &path));
        if output.reply.status == 200 {
            assert!(output.reply.body.contains("/_internal/m/2/"));
        }
    }

    #[test]
    fn dataset_pages_chain_and_answer_auth_differently() {
        let config = config();
        let anonymous = render_maze(&view(&config, "/_internal/datasets/users"));
        assert_eq!(anonymous.reply.status, 200);
        assert!(anonymous.reply.body.contains("next_url"));
        let bogus_view = RequestView {
            headers: &[("authorization".to_owned(), "Bearer nonsense".to_owned())],
            ..view(&config, "/_internal/datasets/users")
        };
        let bogus = render_maze(&bogus_view);
        assert_eq!(bogus.reply.status, 401);
        let token = crate::secret::mint(KEY, "203.0.113.1", "dataset", 0).unwrap();
        let minted_headers = vec![(
            "authorization".to_owned(),
            format!("Bearer {}", token.value),
        )];
        let minted_view = RequestView {
            headers: &minted_headers,
            ..view(&config, "/_internal/datasets/users")
        };
        let minted = render_maze(&minted_view);
        assert_eq!(minted.reply.status, 200);
        assert!(minted.reply.body.contains("\"page\":1"));
        assert!(!minted.reply.body.contains("anonymous view limited"));
    }

    #[test]
    fn deep_dataset_pages_close() {
        let config = config();
        let fixed_view = RequestView {
            query: Some("page=49"),
            ..view(&config, "/_internal/datasets/users")
        };
        assert_eq!(render_maze(&fixed_view).reply.status, 503);
        let fixed_50 = RequestView {
            query: Some("page=50"),
            ..view(&config, "/_internal/datasets/users")
        };
        assert_eq!(render_maze(&fixed_50).reply.status, 410);
    }

    #[test]
    fn robots_disallows_the_maze_prefix() {
        let config = config();
        let output = super::render_robots(&view(&config, "/robots.txt"));
        assert!(output.reply.body.contains("Disallow: /_internal"));
    }

    #[test]
    fn injected_links_point_to_valid_maze_pages_and_vary() {
        let html = "<html><head><title>x</title></head><body>ok</body></html>";
        let injected = inject_links(html, "/_internal", KEY, "203.0.113.1", 5);
        assert!(injected.contains("nofollow"));
        assert!(injected.contains("<!-- "));
        let path = injected
            .split("href=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap();
        assert!(validate_maze_path(KEY, "/_internal", path).is_some());
        let next = inject_links(html, "/_internal", KEY, "203.0.113.1", 6);
        assert_ne!(injected, next);
        let other = inject_links(html, "/_internal", KEY, "203.0.113.2", 5);
        assert_ne!(injected, other);
    }
}
