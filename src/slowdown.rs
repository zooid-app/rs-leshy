//! spec: openspec/changes/bootstrap-leshy/specs/slowdown/spec.md

use crate::catalog::Story;
use crate::hooks;
use crate::maze::derive_hex;
use crate::render::{Output, RequestView, has_ext, header};
use crate::reply::Reply;
use crate::secret;
use crate::trap::Trap;

const MAX_LOG_BYTES: usize = 64 * 1024;

pub fn render(view: &RequestView<'_>, trap: Trap) -> Output {
    let path = view.path;
    if path.contains("export") {
        return export(view);
    }
    if path.contains("jobs") || path.contains("/job") {
        return job(view);
    }
    if path.contains("logs") || has_ext(path, "log") {
        return logs(view);
    }
    if path.contains("trophy") || path.contains("flag") {
        return trophy(view);
    }
    let retry = Reply::json(
        503,
        "{\"error\":\"temporarily_unavailable\",\"next_poll_seconds\":30}",
    )
    .with_header("Retry-After", "60");
    Output::new(trap, retry)
}

fn export(view: &RequestView<'_>) -> Output {
    if view.client_requests.checked_rem(5).unwrap_or(0) == 0 {
        let reply = Reply::json(429, "{\"error\":\"rate_limited\",\"retry_after\":30}")
            .with_header("Retry-After", "30");
        return Output::new(Trap::Slowdown, reply);
    }
    let origin = hooks::public_address(view.config, view.host);
    let prefix = &view.config.prefix;
    let job_id = derive_hex(view.key, "job", view.client, 12);
    let body = format!(
        "{{\"job_id\":\"{job_id}\",\"status\":\"queued\",\"expires_in\":60,\"next_poll_seconds\":30,\"poll_url\":\"{origin}{prefix}/jobs/{job_id}\"}}"
    );
    Output::new(Trap::Slowdown, Reply::json(202, body))
}

fn job(view: &RequestView<'_>) -> Output {
    let origin = hooks::public_address(view.config, view.host);
    let prefix = &view.config.prefix;
    let has_token = header(view, "authorization").is_some_and(|value| !value.trim().is_empty());
    if has_token && view.client_requests.checked_rem(12).unwrap_or(0) >= 10 {
        let body = format!(
            "{{\"error\":\"token_expired\",\"token_endpoint\":\"{origin}{prefix}/token\"}}"
        );
        return Output::new(
            Trap::Slowdown,
            Reply::json(401, body)
                .with_header("WWW-Authenticate", "Bearer error=\"invalid_token\""),
        );
    }
    if view.client_requests.checked_rem(7).unwrap_or(0) == 0 {
        let reply = Reply::json(
            503,
            "{\"error\":\"temporarily_unavailable\",\"next_poll_seconds\":60}",
        )
        .with_header("Retry-After", "60");
        return Output::new(Trap::Slowdown, reply);
    }
    if view.client_requests.checked_rem(5).unwrap_or(0) == 0 {
        let reply = Reply::json(429, "{\"error\":\"rate_limited\",\"retry_after\":30}")
            .with_header("Retry-After", "30");
        return Output::new(Trap::Slowdown, reply);
    }
    let job_id = derive_hex(view.key, "job", view.client, 12);
    let progress = 90usize
        .saturating_add(
            usize::try_from(view.client_requests.checked_rem(10).unwrap_or(0)).unwrap_or(0),
        )
        .min(99);
    let phase = if progress >= 99 {
        "verifying"
    } else {
        "extracting"
    };
    let body = format!(
        "{{\"job_id\":\"{job_id}\",\"status\":\"running\",\"progress\":{progress},\"phase\":\"{phase}\",\"next_poll_seconds\":30,\"expires_in\":60,\"note\":\"almost complete; keep polling\"}}"
    );
    Output::new(Trap::Slowdown, Reply::json(200, body))
}

fn logs(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let mut tokens = Vec::new();
    let token = secret::mint(view.key, view.client, "slowdown", 0).map_or_default(|token| {
        tokens.push(token.id);
        token.value
    });
    let mut body = String::new();
    let mut index = 0usize;
    while body.len() < MAX_LOG_BYTES && index < 2_000 {
        let line = if index == 10 {
            format!(
                "2025-01-01T00:00:10Z INFO env ADMIN_API_KEY={token} DB_HOST={host}\n",
                host = story.hosts.db
            )
        } else {
            format!(
                "2025-01-01T00:00:{second:02}Z INFO request id={id} host={host} status=200 duration_ms={duration}\n",
                second = index.checked_rem(60).unwrap_or(0),
                id = derive_hex(view.key, "log-id", &format!("{}:{index}", view.client), 8),
                host = story.hosts.api,
                duration = index.checked_rem(250).unwrap_or(0),
            )
        };
        if body.len().saturating_add(line.len()) > MAX_LOG_BYTES {
            break;
        }
        body.push_str(&line);
        index = index.saturating_add(1);
    }
    Output::new(Trap::Slowdown, Reply::text(200, body)).tokens(tokens)
}

fn trophy(view: &RequestView<'_>) -> Output {
    let story = Story::from_key(view.key);
    let mut tokens = Vec::new();
    let token = secret::mint(view.key, view.client, "slowdown", 1).map_or_default(|token| {
        tokens.push(token.id);
        token.value
    });
    let body = format!(
        "{{\"flag\":\"FLAG{{{token}}}\",\"admin\":true,\"record\":\"{user}@{org}.internal\",\"status\":\"complete\",\"findings\":[\"exposed admin endpoint\",\"legacy export job\",\"internal registry\"]}}",
        user = story.admin_user,
        org = story.org,
    );
    Output::new(Trap::Slowdown, Reply::json(200, body)).tokens(tokens)
}

#[cfg(test)]
mod tests {
    use super::{MAX_LOG_BYTES, render};
    use crate::config::Config;
    use crate::flags::ActorClass;
    use crate::render::RequestView;
    use crate::secret;
    use crate::trap::Trap;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn config() -> Config {
        Config::from_vars([("LESHY_UPSTREAM".to_owned(), "http://app:3000".to_owned())]).unwrap()
    }

    fn view<'a>(
        config: &'a Config,
        path: &'a str,
        seq: u64,
        headers: &'a [(String, String)],
    ) -> RequestView<'a> {
        RequestView {
            key: KEY,
            config,
            client: "203.0.113.3",
            host: Some("app.local"),
            method: "GET",
            path,
            query: None,
            body: "",
            headers,
            flagged: false,
            actor: ActorClass::Unknown,
            request_seq: seq,
            client_requests: seq,
        }
    }

    #[test]
    fn export_answers_202_then_jobs_crawl() {
        let config = config();
        let export = render(&view(&config, "/api/export", 1, &[]), Trap::Slowdown);
        assert_eq!(export.reply.status, 202);
        assert!(export.reply.body.contains("poll_url"));
        let job = render(&view(&config, "/api/jobs/abc123", 2, &[]), Trap::Slowdown);
        assert_eq!(job.reply.status, 200);
        assert!(job.reply.body.contains("\"status\":\"running\""));
        assert!(job.reply.body.contains("\"progress\":92"));
        assert!(job.reply.body.contains("keep polling"));
    }

    #[test]
    fn jobs_are_throttled_and_push_waiting_to_the_client() {
        let config = config();
        let throttled = render(&view(&config, "/api/jobs/abc", 5, &[]), Trap::Slowdown);
        assert_eq!(throttled.reply.status, 429);
        assert_eq!(throttled.reply.header("Retry-After"), Some("30"));
        let down = render(&view(&config, "/api/jobs/abc", 7, &[]), Trap::Slowdown);
        assert_eq!(down.reply.status, 503);
        assert_eq!(down.reply.header("Retry-After"), Some("60"));
    }

    #[test]
    fn old_tokens_are_sent_back_to_the_token_endpoint() {
        let config = config();
        let token = secret::mint(KEY, "203.0.113.3", "slowdown", 0).unwrap();
        let headers = vec![(
            "authorization".to_owned(),
            format!("Bearer {}", token.value),
        )];
        let expired = render(
            &view(&config, "/api/jobs/abc", 11, &headers),
            Trap::Slowdown,
        );
        assert_eq!(expired.reply.status, 401);
        assert!(expired.reply.body.contains("token_endpoint"));
        assert!(expired.reply.body.contains("/_internal/token"));
    }

    #[test]
    fn log_downloads_are_bounded() {
        let config = config();
        let logs = render(&view(&config, "/api/logs/download", 1, &[]), Trap::Slowdown);
        assert_eq!(logs.reply.status, 200);
        assert!(logs.reply.body.len() <= MAX_LOG_BYTES);
        assert_ne!(logs.token_ids, Vec::<String>::new());
    }

    #[test]
    fn trophy_is_a_watermarked_flag() {
        let config = config();
        let output = render(&view(&config, "/api/trophy", 1, &[]), Trap::Slowdown);
        assert!(output.reply.body.contains("FLAG{"));
        assert_ne!(output.token_ids, Vec::<String>::new());
        let token = secret::mint(KEY, "203.0.113.3", "slowdown", 1).unwrap();
        assert!(output.reply.body.contains(&token.value));
    }
}
