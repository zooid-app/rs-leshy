//! spec: openspec/changes/route-aware-traps/specs/route-ownership/spec.md

use std::collections::HashMap;

pub const MAX_PATTERNS: usize = 4096;
pub const MAX_PATTERN_LEN: usize = 512;
pub const MAX_OPENAPI_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteStatus {
    Untracked,
    Owned,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Param,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePattern {
    segments: Vec<Segment>,
    tail: bool,
}

pub fn parse_pattern(raw: &str) -> Option<RoutePattern> {
    if raw.len() > MAX_PATTERN_LEN
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#'))
    {
        return None;
    }
    let rest = raw.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(RoutePattern {
            segments: Vec::new(),
            tail: false,
        });
    }
    let mut segments = Vec::new();
    let mut tail = false;
    let mut parts = rest.split('/').peekable();
    while let Some(part) = parts.next() {
        if tail || part.is_empty() {
            return None;
        }
        if part == "*" {
            if parts.peek().is_some() {
                return None;
            }
            tail = true;
            continue;
        }
        if let Some(inner) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
            let valid = !inner.is_empty()
                && inner.chars().all(|c| {
                    !c.is_control() && !c.is_whitespace() && !matches!(c, '{' | '}' | '/')
                });
            if !valid {
                return None;
            }
            segments.push(Segment::Param);
            continue;
        }
        if part.contains(['{', '}', '*']) {
            return None;
        }
        segments.push(Segment::Literal(part.to_owned()));
    }
    Some(RoutePattern { segments, tail })
}

impl RoutePattern {
    fn matches_path(&self, path: &str) -> bool {
        if path == "/" {
            return self.segments.is_empty();
        }
        let Some(rest) = path.strip_prefix('/') else {
            return false;
        };
        let mut parts = rest.split('/');
        for segment in &self.segments {
            let Some(part) = parts.next() else {
                return false;
            };
            match segment {
                Segment::Literal(literal) => {
                    if literal != part {
                        return false;
                    }
                }
                Segment::Param => {
                    if part.is_empty() {
                        return false;
                    }
                }
            }
        }
        self.tail || parts.next().is_none()
    }
}

#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    first: HashMap<String, Vec<RoutePattern>>,
    dynamic: Vec<RoutePattern>,
    count: usize,
}

impl RouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_raws<I, S>(raws: I) -> Option<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut table = Self::new();
        for raw in raws {
            let pattern = parse_pattern(raw.as_ref())?;
            if !table.insert(pattern) {
                return None;
            }
        }
        Some(table)
    }

    pub fn insert(&mut self, pattern: RoutePattern) -> bool {
        if self.count >= MAX_PATTERNS {
            return false;
        }
        if let Some(Segment::Literal(first)) = pattern.segments.first() {
            let key = first.clone();
            self.first.entry(key).or_default().push(pattern);
        } else {
            self.dynamic.push(pattern);
        }
        self.count = self.count.saturating_add(1);
        true
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn matches(&self, path: &str) -> bool {
        if let Some(first) = first_segment(path)
            && let Some(patterns) = self.first.get(first)
            && patterns.iter().any(|pattern| pattern.matches_path(path))
        {
            return true;
        }
        self.dynamic
            .iter()
            .any(|pattern| pattern.matches_path(path))
    }
}

fn first_segment(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return None;
    }
    let first = rest.split('/').next()?;
    (!first.is_empty()).then_some(first)
}

pub fn extract_openapi_paths(body: &[u8]) -> Option<Vec<String>> {
    if body.len() > MAX_OPENAPI_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let paths = value.get("paths")?.as_object()?;
    if paths.len() > MAX_PATTERNS {
        return None;
    }
    let mut patterns = Vec::new();
    for key in paths.keys() {
        if parse_pattern(key).is_some() {
            patterns.push(key.clone());
        }
    }
    (!patterns.is_empty()).then_some(patterns)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{
        MAX_OPENAPI_BYTES, MAX_PATTERNS, RouteTable, extract_openapi_paths, parse_pattern,
    };

    #[test]
    fn exact_and_template_and_tail_patterns_match() {
        let table = RouteTable::from_raws([
            "/",
            "/health",
            "/api/users/{id}",
            "/api/users/{id}/posts/{post}",
            "/static/*",
        ])
        .unwrap();
        assert!(table.matches("/"));
        assert!(table.matches("/health"));
        assert!(!table.matches("/health/live"));
        assert!(table.matches("/api/users/123"));
        assert!(!table.matches("/api/users"));
        assert!(!table.matches("/api/users/123/"));
        assert!(table.matches("/api/users/42/posts/abc"));
        assert!(table.matches("/static/app.js"));
        assert!(table.matches("/static/a/b"));
        assert!(table.matches("/static"));
        assert!(!table.matches("/other"));
        assert!(!table.matches("relative"));
    }

    #[test]
    fn root_and_catch_all_patterns() {
        let root_only = RouteTable::from_raws(["/"]).unwrap();
        assert!(root_only.matches("/"));
        assert!(!root_only.matches("/x"));
        let catch_all = RouteTable::from_raws(["/*"]).unwrap();
        assert!(catch_all.matches("/"));
        assert!(catch_all.matches("/x/y"));
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        for raw in [
            "",
            "relative",
            "/foo/",
            "/foo//bar",
            "/api/{id",
            "/api/{}/x",
            "/api/*/x",
            "/api/**",
            "/api/a b",
            "/api/a?b",
            "/api/a#b",
        ] {
            assert!(parse_pattern(raw).is_none(), "{raw}");
        }
        assert!(parse_pattern(&format!("/{}", "a".repeat(512))).is_none());
        assert!(parse_pattern("/api/{id}/x/{name}").is_some());
    }

    #[test]
    fn table_enforces_pattern_cap() {
        let mut table = RouteTable::new();
        for index in 0..MAX_PATTERNS {
            let pattern = parse_pattern(&format!("/p{index}")).unwrap();
            assert!(table.insert(pattern));
        }
        let extra = parse_pattern("/overflow").unwrap();
        assert!(!table.insert(extra));
    }

    #[test]
    fn openapi_extracts_only_path_keys() {
        let body = br#"{"openapi":"3.0.0","info":{"title":"x"},"paths":{"/api/users/{id}":{},"/health":{"get":{}},"/static/*":{}}}"#;
        let paths = extract_openapi_paths(body).unwrap();
        assert_eq!(paths, vec!["/api/users/{id}", "/health", "/static/*"]);
    }

    #[test]
    fn openapi_rejects_invalid_or_empty_documents() {
        assert!(extract_openapi_paths(b"not json").is_none());
        assert!(extract_openapi_paths(br#"{"openapi":"3.0.0"}"#).is_none());
        assert!(extract_openapi_paths(br#"{"paths":{}}"#).is_none());
        assert!(extract_openapi_paths(br#"{"paths":{"/bad path":{}}}"#).is_none());
        assert!(extract_openapi_paths(br#"{"paths":[]}"#).is_none());
    }

    #[test]
    fn openapi_enforces_size_and_path_caps() {
        let mut oversized = Vec::with_capacity(MAX_OPENAPI_BYTES);
        oversized.resize(MAX_OPENAPI_BYTES.saturating_add(1), b' ');
        assert!(extract_openapi_paths(&oversized).is_none());

        let mut body = String::from("{\"paths\":{");
        for index in 0..=MAX_PATTERNS {
            if index > 0 {
                body.push(',');
            }
            let _ = write!(body, "\"/p{index}\":{{}}");
        }
        body.push_str("}}");
        assert!(extract_openapi_paths(body.as_bytes()).is_none());
    }
}
