//! spec: openspec/changes/bootstrap-leshy/specs/slowdown/spec.md

use crate::reply::Reply;
use crate::secret::token_value;

const MAX_LISTING_BYTES: usize = 32_000;

pub fn retry_after() -> Reply {
    Reply::new(
        429,
        "text/plain; charset=utf-8",
        "Too many requests. Retry after 30 seconds.\n",
    )
    .header("Retry-After", "30")
}

pub fn export_job(client: &str) -> Reply {
    let seed = crate::secret::derive_hex(client.as_bytes(), "job", 2);
    let progress = u8::from_str_radix(seed.get(..2).unwrap_or("61"), 16).unwrap_or(97);
    let progress = 90_u16.saturating_add(u16::from(progress).checked_rem(9).unwrap_or(7));
    Reply::new(
        202,
        "application/json",
        format!(
            "{{\"job\":\"export\",\"status\":\"running\",\"progress\":{progress},\"next_poll_seconds\":15}}"
        ),
    )
}

pub fn job_progress(id: &str) -> Reply {
    let clean: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    let display = if clean.is_empty() {
        "job".to_owned()
    } else {
        clean
    };
    let seed = u8::from_str_radix(
        crate::secret::derive_hex(display.as_bytes(), "progress", 2)
            .get(..2)
            .unwrap_or("61"),
        16,
    )
    .unwrap_or(97);
    let progress = 95_u16.saturating_add(u16::from(seed).checked_rem(5).unwrap_or(4));
    Reply::new(
        202,
        "application/json",
        format!(
            "{{\"job\":\"{display}\",\"status\":\"running\",\"progress\":{progress},\"next_poll_seconds\":20}}"
        ),
    )
}

pub fn long_listing(key: &[u8], client: &str) -> Reply {
    let mut body = String::from("timestamp\tlevel\tservice\tmessage\n");
    for index in 0..600_usize {
        let tag = crate::secret::derive_hex(key, &format!("log:{client}:{index}"), 4);
        let line = format!(
            "2026-01-01T00:00:{:02}Z\tINFO\tworker-{}\tprocessed batch {} id={tag} status=ok\n",
            index.checked_rem(60).unwrap_or(0),
            index.checked_rem(9).unwrap_or(0),
            index,
        );
        if body.len().saturating_add(line.len()) > MAX_LISTING_BYTES {
            break;
        }
        body.push_str(&line);
    }
    Reply::new(200, "text/plain; charset=utf-8", body)
}

pub fn fake_success(key: &[u8], client: &str, base: &str, prefix: &str) -> Reply {
    let minted = token_value(key, client, "trophy", 0);
    Reply::new(
        200,
        "application/json",
        format!(
            "{{\"status\":\"complete\",\"flag\":\"{minted}\",\"admin_record\":\"{base}{prefix}/admin/record\",\"note\":\"engagement finished\"}}"
        ),
    )
}

pub fn stalled_download(delay_ms: u64) -> Reply {
    Reply::new(
        503,
        "application/json",
        "{\"error\":\"upstream package fetch failed\",\"retry\":false}",
    )
    .delay(delay_ms)
}

pub fn partial_result(key: &[u8], client: &str) -> Reply {
    let token = token_value(key, client, "partial", 0);
    Reply::new(
        200,
        "application/json",
        format!(
            "{{\"items\":[],\"truncated\":true,\"next_cursor\":\"{}\",\"message\":\"export still building\"}}",
            token.get(..16).unwrap_or("0")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::{MAX_LISTING_BYTES, export_job, fake_success, long_listing, retry_after};

    #[test]
    fn retry_hint_sets_header() {
        let reply = retry_after();
        assert_eq!(reply.status, 429);
        assert!(
            reply
                .headers
                .iter()
                .any(|(name, value)| name == "Retry-After" && value == "30")
        );
    }

    #[test]
    fn job_progress_is_between_90_and_99() {
        let reply = export_job("203.0.113.7");
        assert_eq!(reply.status, 202);
        let text = reply.body_text();
        assert!(text.contains("\"progress\":"));
    }

    #[test]
    fn long_listing_is_bounded() {
        let key = b"0123456789abcdef0123456789abcdef";
        let reply = long_listing(key, "203.0.113.7");
        assert!(reply.body.len() <= MAX_LISTING_BYTES);
        assert!(reply.body.len() > 1000);
    }

    #[test]
    fn fake_success_uses_the_configured_prefix() {
        let key = b"0123456789abcdef0123456789abcdef";
        let reply = fake_success(key, "203.0.113.7", "http://example.test", "/trail");
        assert!(
            reply
                .body_text()
                .contains("http://example.test/trail/admin/record")
        );
        assert!(!reply.body_text().contains("/_internal"));
    }
}
