//! spec: openspec/changes/bootstrap-leshy/specs/fake-secrets/spec.md
//! why: one token shape keeps scanning simple. A token is 64 lowercase hex chars,
//! 16 bytes of keyed identifier followed by 16 bytes of keyed watermark.

use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use sha2::Sha256;

pub const ID_HEX_LEN: usize = 32;
pub const TOKEN_HEX_LEN: usize = 64;
const MAX_SCAN_DEPTH: u8 = 2;
const MAX_JWT_LEN: usize = 8192;

const HEX: &[u8; 16] = b"0123456789abcdef";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub id: String,
    pub value: String,
}

fn hmac_bytes(key: &[u8], data: &[u8]) -> Option<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().zip(bytes.iter()) {
        *dst = *src;
    }
    Some(out)
}

fn hmac_parts(key: &[u8], parts: &[&[u8]]) -> Option<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().zip(bytes.iter()) {
        *dst = *src;
    }
    Some(out)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        let hi = byte.checked_shr(4).unwrap_or(0) & 0x0f;
        let lo = byte & 0x0f;
        if let Some(c) = HEX.get(usize::from(hi)) {
            out.push(char::from(*c));
        }
        if let Some(c) = HEX.get(usize::from(lo)) {
            out.push(char::from(*c));
        }
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a')?.checked_add(10),
        b'A'..=b'F' => byte.checked_sub(b'A')?.checked_add(10),
        _ => None,
    }
}

fn normalize_hex(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    if bytes.len() != TOKEN_HEX_LEN {
        return None;
    }
    let mut out = String::with_capacity(TOKEN_HEX_LEN);
    for byte in bytes {
        let value = hex_value(*byte)?;
        let c = HEX.get(usize::from(value))?;
        out.push(char::from(*c));
    }
    Some(out)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn token_id(key: &[u8], client: &str, trap: &str, position: usize) -> Option<String> {
    let position = position.to_string();
    let bytes = hmac_parts(
        key,
        &[
            b"leshy-id\0",
            client.as_bytes(),
            b"\0",
            trap.as_bytes(),
            b"\0",
            position.as_bytes(),
        ],
    )?;
    let mut out = String::with_capacity(ID_HEX_LEN);
    for byte in bytes.iter().take(16) {
        let hi = byte.checked_shr(4).unwrap_or(0) & 0x0f;
        let lo = byte & 0x0f;
        if let Some(c) = HEX.get(usize::from(hi)) {
            out.push(char::from(*c));
        }
        if let Some(c) = HEX.get(usize::from(lo)) {
            out.push(char::from(*c));
        }
    }
    Some(out)
}

pub fn mint(key: &[u8], client: &str, trap: &str, position: usize) -> Option<Token> {
    let id = token_id(key, client, trap, position)?;
    let mac = hmac_bytes(key, format!("leshy-tok\0{id}").as_bytes())?;
    let mut value = id.clone();
    for byte in mac.iter().take(16) {
        let hi = byte.checked_shr(4).unwrap_or(0) & 0x0f;
        let lo = byte & 0x0f;
        if let Some(c) = HEX.get(usize::from(hi)) {
            value.push(char::from(*c));
        }
        if let Some(c) = HEX.get(usize::from(lo)) {
            value.push(char::from(*c));
        }
    }
    Some(Token { id, value })
}

pub fn verify_candidate(key: &[u8], candidate: &str) -> Option<String> {
    let normalized = normalize_hex(candidate)?;
    let id_part = normalized.get(..ID_HEX_LEN)?;
    let mac_part = normalized.get(ID_HEX_LEN..TOKEN_HEX_LEN)?;
    let expected = hmac_bytes(key, format!("leshy-tok\0{id_part}").as_bytes())?;
    let mut expected_hex = String::with_capacity(32);
    for byte in expected.iter().take(16) {
        let hi = byte.checked_shr(4).unwrap_or(0) & 0x0f;
        let lo = byte & 0x0f;
        if let Some(c) = HEX.get(usize::from(hi)) {
            expected_hex.push(char::from(*c));
        }
        if let Some(c) = HEX.get(usize::from(lo)) {
            expected_hex.push(char::from(*c));
        }
    }
    if constant_time_eq(expected_hex.as_bytes(), mac_part.as_bytes()) {
        Some(id_part.to_owned())
    } else {
        None
    }
}

pub fn scan(key: &[u8], text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    scan_into(key, text, &mut ids, 0);
    ids
}

fn scan_into(key: &[u8], text: &str, ids: &mut Vec<String>, depth: u8) {
    scan_text(key, text, ids, depth);
}

fn push_id(ids: &mut Vec<String>, id: String) {
    if !ids.iter().any(|existing| existing == &id) {
        ids.push(id);
    }
}

fn scan_text(key: &[u8], text: &str, ids: &mut Vec<String>, depth: u8) {
    let bytes = text.as_bytes();
    if bytes.len() >= TOKEN_HEX_LEN {
        let mut run_start: Option<usize> = None;
        for (index, byte) in bytes.iter().enumerate() {
            let is_hex = hex_value(*byte).is_some();
            match (run_start, is_hex) {
                (None, true) => run_start = Some(index),
                (Some(start), false) => {
                    scan_hex_run(key, bytes, start, index, ids);
                    run_start = None;
                }
                _ => {}
            }
        }
        if let Some(start) = run_start {
            scan_hex_run(key, bytes, start, bytes.len(), ids);
        }
    }
    if depth < MAX_SCAN_DEPTH && text.bytes().filter(|byte| *byte == b'.').count() >= 2 {
        scan_jwts(key, text, ids, depth);
    }
}

fn scan_hex_run(key: &[u8], bytes: &[u8], start: usize, end: usize, ids: &mut Vec<String>) {
    let mut pos = start;
    loop {
        let window_end = pos.saturating_add(TOKEN_HEX_LEN);
        if window_end > end {
            break;
        }
        let Some(window) = bytes.get(pos..window_end) else {
            break;
        };
        if let Ok(candidate) = std::str::from_utf8(window)
            && let Some(id) = verify_candidate(key, candidate)
        {
            push_id(ids, id);
        }
        match pos.checked_add(1) {
            Some(next) => pos = next,
            None => break,
        }
    }
}

fn scan_jwts(key: &[u8], text: &str, ids: &mut Vec<String>, depth: u8) {
    for part in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '<' | '>' | '[' | ']' | '{' | '}'
            )
    }) {
        if part.len() > MAX_JWT_LEN || part.bytes().filter(|byte| *byte == b'.').count() != 2 {
            continue;
        }
        let mut segments = part.split('.');
        let (Some(_header), Some(payload), Some(_signature)) =
            (segments.next(), segments.next(), segments.next())
        else {
            continue;
        };
        if let Some(decoded) = b64_decode(payload, true)
            && let Ok(payload_text) = std::str::from_utf8(&decoded)
            && depth < MAX_SCAN_DEPTH
        {
            scan_text(
                key,
                payload_text,
                ids,
                depth.checked_add(1).unwrap_or(depth),
            );
        }
    }
}

fn scan_header_pair(key: &[u8], name: &str, value: &str, ids: &mut Vec<String>) {
    scan_into(key, name, ids, 0);
    scan_into(key, value, ids, 0);
    if name.eq_ignore_ascii_case("authorization")
        && let Some(encoded) = strip_prefix_ignore_case(value, "basic ")
        && let Some(decoded) = b64_decode(encoded.trim(), false)
        && let Ok(decoded) = std::str::from_utf8(&decoded)
    {
        scan_into(key, decoded, ids, 0);
    }
}

pub fn scan_request(
    key: &[u8],
    headers: &[(String, String)],
    path: &str,
    query: Option<&str>,
    body: Option<&str>,
) -> Vec<String> {
    let mut ids = Vec::new();
    scan_into(key, path, &mut ids, 0);
    if let Some(query) = query {
        scan_into(key, query, &mut ids, 0);
    }
    for (name, value) in headers {
        scan_header_pair(key, name, value, &mut ids);
    }
    if let Some(body) = body {
        scan_into(key, body, &mut ids, 0);
    }
    ids
}

pub fn scan_header_map(
    key: &[u8],
    headers: &HeaderMap,
    path: &str,
    query: Option<&str>,
) -> Vec<String> {
    let mut ids = Vec::new();
    scan_into(key, path, &mut ids, 0);
    if let Some(query) = query {
        scan_into(key, query, &mut ids, 0);
    }
    for (name, value) in headers {
        if let Ok(text) = value.to_str() {
            scan_header_pair(key, name.as_str(), text, &mut ids);
        } else {
            let lossy = String::from_utf8_lossy(value.as_bytes());
            scan_header_pair(key, name.as_str(), &lossy, &mut ids);
        }
    }
    ids
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        value.get(prefix.len()..)
    } else {
        None
    }
}

pub fn b64_decode(input: &str, url_safe: bool) -> Option<Vec<u8>> {
    if input.len() > 65_536 {
        return None;
    }
    let mut values = Vec::new();
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        let value = match byte {
            b'A'..=b'Z' => byte.checked_sub(b'A')?,
            b'a'..=b'z' => byte.checked_sub(b'a')?.checked_add(26)?,
            b'0'..=b'9' => byte.checked_sub(b'0')?.checked_add(52)?,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return None,
        };
        values.push(value);
    }
    if values.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let (v0, v1, v2, v3) = (
            *chunk.first()?,
            *chunk.get(1)?,
            chunk.get(2).copied(),
            chunk.get(3).copied(),
        );
        let b0 = v0
            .checked_shl(2)
            .unwrap_or(0)
            .checked_add(v1.checked_shr(4).unwrap_or(0))
            .unwrap_or(0);
        out.push(b0);
        if let Some(v2) = v2 {
            let b1 = (v1 & 0x0f)
                .checked_shl(4)
                .unwrap_or(0)
                .checked_add(v2.checked_shr(2).unwrap_or(0))
                .unwrap_or(0);
            out.push(b1);
            if let Some(v3) = v3 {
                let b2 = (v2 & 0x03)
                    .checked_shl(6)
                    .unwrap_or(0)
                    .checked_add(v3)
                    .unwrap_or(0);
                out.push(b2);
            }
        }
    }
    Some(out)
}

fn b64_encode_url(input: &[u8]) -> String {
    let mut out = Vec::new();
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied();
        let b2 = chunk.get(2).copied();
        let i0 = b0.checked_shr(2).unwrap_or(0);
        let i1 = (b0 & 0x03)
            .checked_shl(4)
            .unwrap_or(0)
            .checked_add(b1.unwrap_or(0).checked_shr(4).unwrap_or(0))
            .unwrap_or(0);
        if let Some(c) = B64URL.get(usize::from(i0)) {
            out.push(*c);
        }
        if let Some(c) = B64URL.get(usize::from(i1)) {
            out.push(*c);
        }
        if let Some(b1) = b1 {
            let i2 = (b1 & 0x0f)
                .checked_shl(2)
                .unwrap_or(0)
                .checked_add(b2.unwrap_or(0).checked_shr(6).unwrap_or(0))
                .unwrap_or(0);
            if let Some(c) = B64URL.get(usize::from(i2)) {
                out.push(*c);
            }
            if let Some(b2) = b2 {
                let i3 = b2 & 0x3f;
                if let Some(c) = B64URL.get(usize::from(i3)) {
                    out.push(*c);
                }
            }
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

pub fn mint_jwt(key: &[u8], client: &str, trap: &str, position: usize) -> Option<(String, Token)> {
    let token = mint(key, client, trap, position)?;
    let header = b64_encode_url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_text = format!(
        r#"{{"iss":"internal-auth","sub":"svc-account","aud":"internal","jti":"{}","scope":"read","exp":4070908800}}"#,
        token.value
    );
    let payload = b64_encode_url(payload_text.as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signature = hmac_bytes(key, format!("leshy-jwt\0{signing_input}").as_bytes())?;
    let signature = b64_encode_url(&signature);
    Some((format!("{signing_input}.{signature}"), token))
}

pub fn b64_encode_standard(input: &[u8]) -> String {
    let mut out = Vec::new();
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied();
        let b2 = chunk.get(2).copied();
        let i0 = b0.checked_shr(2).unwrap_or(0);
        let i1 = (b0 & 0x03)
            .checked_shl(4)
            .unwrap_or(0)
            .checked_add(b1.unwrap_or(0).checked_shr(4).unwrap_or(0))
            .unwrap_or(0);
        if let Some(c) = B64URL.get(usize::from(i0)) {
            out.push(remap_standard(*c));
        }
        if let Some(c) = B64URL.get(usize::from(i1)) {
            out.push(remap_standard(*c));
        }
        if let Some(b1) = b1 {
            let i2 = (b1 & 0x0f)
                .checked_shl(2)
                .unwrap_or(0)
                .checked_add(b2.unwrap_or(0).checked_shr(6).unwrap_or(0))
                .unwrap_or(0);
            if let Some(c) = B64URL.get(usize::from(i2)) {
                out.push(remap_standard(*c));
            }
            if let Some(b2) = b2 {
                let i3 = b2 & 0x3f;
                if let Some(c) = B64URL.get(usize::from(i3)) {
                    out.push(remap_standard(*c));
                }
            }
        } else {
            out.push(b'=');
            if chunk.len() == 1 {
                out.push(b'=');
            }
        }
        if chunk.len() == 2 {
            out.push(b'=');
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

fn remap_standard(c: u8) -> u8 {
    match c {
        b'-' => b'+',
        b'_' => b'/',
        other => other,
    }
}

pub fn verify_jwt_signature(key: &[u8], jwt: &str) -> bool {
    let mut parts = jwt.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let signing_input = format!("{header}.{payload}");
    let Some(expected) = hmac_bytes(key, format!("leshy-jwt\0{signing_input}").as_bytes()) else {
        return false;
    };
    let expected = b64_encode_url(&expected);
    constant_time_eq(expected.as_bytes(), signature.as_bytes())
}

pub fn sign(key: &[u8], label: &str, data: &str) -> Option<String> {
    let mac = hmac_bytes(key, format!("leshy-{label}\0{data}").as_bytes())?;
    Some(hex_encode(&mac))
}

pub fn verify_signature(key: &[u8], label: &str, data: &str, signature: &str) -> bool {
    let Some(expected) = sign(key, label, data) else {
        return false;
    };
    let signature = signature.trim();
    let Some(normalized) = normalize_hex(signature) else {
        return false;
    };
    constant_time_eq(expected.as_bytes(), normalized.as_bytes())
}

pub fn mint_canary(key: &[u8], client: &str, position: usize) -> Option<Token> {
    mint(key, client, "canary", position)
}

#[cfg(test)]
mod tests {
    use super::{
        ID_HEX_LEN, TOKEN_HEX_LEN, b64_decode, constant_time_eq, mint, mint_jwt, scan,
        scan_request, sign, token_id, verify_candidate, verify_jwt_signature, verify_signature,
    };

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn tokens_are_stable_and_client_bound() {
        let a = mint(KEY, "10.0.0.1", "dotenv", 0).unwrap();
        let again = mint(KEY, "10.0.0.1", "dotenv", 0).unwrap();
        let b = mint(KEY, "10.0.0.2", "dotenv", 0).unwrap();
        assert_eq!(a, again);
        assert_ne!(a.value, b.value);
        assert_eq!(a.value.len(), TOKEN_HEX_LEN);
        assert_eq!(a.id.len(), ID_HEX_LEN);
        assert!(a.value.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(token_id(KEY, "10.0.0.1", "dotenv", 0).unwrap(), a.id);
    }

    #[test]
    fn candidate_is_recognised_inside_other_text() {
        let token = mint(KEY, "10.0.0.1", "dotenv", 1).unwrap();
        let text = format!("prefix-{}-suffix", token.value);
        assert_eq!(scan(KEY, &text), vec![token.id.clone()]);
        assert_eq!(
            verify_candidate(KEY, &token.value.to_uppercase()),
            Some(token.id.clone())
        );
    }

    #[test]
    fn forged_lookalike_is_not_recognised() {
        let token = mint(KEY, "10.0.0.1", "dotenv", 1).unwrap();
        let mut forged = token.value.clone();
        let last = forged.pop().unwrap();
        forged.push(if last == '0' { '1' } else { '0' });
        assert!(verify_candidate(KEY, &forged).is_none());
        assert_eq!(scan(KEY, &forged), Vec::<String>::new());
        let other = forged.repeat(2);
        assert_eq!(scan(KEY, &other), Vec::<String>::new());
    }

    #[test]
    fn replay_in_basic_auth_is_detected() {
        let token = mint(KEY, "10.0.0.1", "dotenv", 2).unwrap();
        let encoded = format!("Basic {}", base64(&format!("admin:{}", token.value)));
        let headers = vec![("authorization".to_owned(), encoded)];
        let ids = scan_request(KEY, &headers, "/api/login", None, None);
        assert_eq!(ids, vec![token.id.clone()]);
    }

    #[test]
    fn jwt_contains_a_watermarked_candidate() {
        let (jwt, token) = mint_jwt(KEY, "10.0.0.1", "auth", 0).unwrap();
        assert!(verify_jwt_signature(KEY, &jwt));
        let ids = scan(KEY, &jwt);
        assert!(ids.contains(&token.id));
        let headers = vec![("authorization".to_owned(), format!("Bearer {jwt}"))];
        assert!(scan_request(KEY, &headers, "/api/me", None, None).contains(&token.id));
    }

    #[test]
    fn body_and_query_are_scanned() {
        let token = mint(KEY, "10.0.0.1", "gate", 0).unwrap();
        let body = format!("password={}&user=admin", token.value);
        let ids = scan_request(KEY, &[], "/admin/gate", Some("k=v"), Some(&body));
        assert!(ids.contains(&token.id));
    }

    #[test]
    fn signatures_and_constant_time_compare_work() {
        let sig = sign(KEY, "maze", "depth-2").unwrap();
        assert!(verify_signature(KEY, "maze", "depth-2", &sig));
        assert!(!verify_signature(KEY, "maze", "depth-3", &sig));
        assert!(!verify_signature(KEY, "form", "depth-2", &sig));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn base64_decodes_known_values() {
        assert_eq!(b64_decode("aGVsbG8=", false).unwrap(), b"hello");
        assert_eq!(b64_decode("ZGVjb3k", true).unwrap(), b"decoy");
        assert!(b64_decode("!!!", false).is_none());
    }

    fn base64(input: &str) -> String {
        super::b64_encode_url(input.as_bytes())
            .replace('-', "+")
            .replace('_', "/")
    }
}
