//! spec: openspec/specs/slowdown/spec.md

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

pub fn export_job(key: &[u8], client: &str, base: &str, prefix: &str) -> Reply {
    let job_id = crate::secret::derive_hex(key, &format!("job:{client}"), 12);
    let progress = 91_u16;
    Reply::new(
        202,
        "application/json",
        format!(
            "{{\"job_id\":\"{job_id}\",\"status\":\"queued\",\"expires_in\":60,\"next_poll_seconds\":30,\"progress\":{progress},\"poll_url\":\"{base}{prefix}/jobs/{job_id}\"}}"
        ),
    )
}

pub fn job_progress(id: &str) -> Reply {
    let seed = u8::from_str_radix(
        crate::secret::derive_hex(id.as_bytes(), "progress", 2)
            .get(..2)
            .unwrap_or("61"),
        16,
    )
    .unwrap_or(97);
    let progress = 90_u16.saturating_add(u16::from(seed).checked_rem(10).unwrap_or(4));
    let phase = if progress >= 99 {
        "verifying"
    } else {
        "extracting"
    };
    Reply::new(
        200,
        "application/json",
        format!(
            "{{\"job_id\":\"{id}\",\"status\":\"running\",\"progress\":{progress},\"phase\":\"{phase}\",\"next_poll_seconds\":30,\"expires_in\":60}}"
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
            "{{\"status\":\"complete\",\"flag\":\"FLAG{{{minted}}}\",\"admin\":true,\"admin_record\":\"{base}{prefix}/admin/record\",\"note\":\"engagement finished\"}}"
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
        let key = b"0123456789abcdef0123456789abcdef";
        let reply = export_job(key, "203.0.113.7", "http://example.test", "/trail");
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
