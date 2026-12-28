//! spec: openspec/changes/bootstrap-leshy/specs/decoys/spec.md

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub delay_ms: u64,
    pub trickle: bool,
}

impl Reply {
    pub fn new(status: u16, content_type: &str, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: content_type.to_owned(),
            body: body.into().into_bytes(),
            headers: vec![
                ("Cache-Control".to_owned(), "no-store".to_owned()),
                ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
            ],
            delay_ms: 0,
            trickle: false,
        }
    }

    #[must_use]
    pub fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self::new(status, content_type, "").with_body(body)
    }

    #[must_use]
    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }

    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    #[must_use]
    pub fn delay(mut self, delay_ms: u64) -> Self {
        self.delay_ms = delay_ms;
        self
    }

    #[must_use]
    pub fn trickle(mut self) -> Self {
        self.trickle = true;
        self
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::Reply;

    #[test]
    fn decoys_are_uncacheable_by_default() {
        let reply = Reply::new(200, "text/plain", "hello");
        assert!(
            reply
                .headers
                .iter()
                .any(|(name, value)| name == "Cache-Control" && value == "no-store")
        );
        assert!(
            reply
                .headers
                .iter()
                .any(|(name, _)| name == "X-Content-Type-Options")
        );
    }
}
