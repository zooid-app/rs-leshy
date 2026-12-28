//! spec: openspec/specs/fake-secrets/spec.md

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const ID_HEX_LEN: usize = 32;
const WATERMARK_HEX_LEN: usize = 32;
const TOKEN_HEX_LEN: usize = ID_HEX_LEN + WATERMARK_HEX_LEN;
const WEAK_HEX_LEN: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minted {
    pub value: String,
    pub id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResult {
    pub ids: Vec<String>,
    pub forged_weak: bool,
}

impl ScanResult {
    pub fn replay(&self) -> &[String] {
        &self.ids
    }

    pub fn merge(&mut self, other: Self) {
        for id in other.ids {
            if !self.ids.contains(&id) {
                self.ids.push(id);
            }
        }
        self.forged_weak |= other.forged_weak;
    }
}

pub fn random_key() -> Option<[u8; 32]> {
    let mut key = [0_u8; 32];
    getrandom::fill(&mut key).ok()?;
    Some(key)
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(
            DIGITS.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'),
        ));
        out.push(char::from(
            DIGITS
                .get(usize::from(byte & 0x0f))
                .copied()
                .unwrap_or(b'0'),
        ));
    }
    out
}

pub fn derive_hex(key: &[u8], label: &str, bytes: usize) -> String {
    let digest = hmac_bytes(key, &[label.as_bytes()]).unwrap_or([0_u8; 32]);
    let take = bytes.min(32);
    hex(digest.get(..take).unwrap_or(&[]))
}

fn hmac_bytes(key: &[u8], parts: &[&[u8]]) -> Option<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(bytes.iter()) {
        *slot = *byte;
    }
    Some(out)
}

fn derive_id(key: &[u8], client: &str, trap: &str, position: usize) -> Option<String> {
    let position = position.to_string();
    let bytes = hmac_bytes(
        key,
        &[
            b"id",
            client.as_bytes(),
            b"\0",
            trap.as_bytes(),
            b"\0",
            position.as_bytes(),
        ],
    )?;
    Some(hex(bytes.get(..16)?))
}

fn watermark_for(key: &[u8], id: &str) -> Option<String> {
    let bytes = hmac_bytes(key, &[b"wm", id.as_bytes()])?;
    Some(hex(bytes.get(..16)?))
}

fn token_for_id(key: &[u8], id: &str) -> Option<String> {
    Some(format!("{id}{}", watermark_for(key, id)?))
}

pub fn mint_token(key: &[u8], client: &str, trap: &str, position: usize) -> Option<Minted> {
    let id = derive_id(key, client, trap, position)?;
    let value = token_for_id(key, &id)?;
    Some(Minted { value, id })
}

pub fn mint(key: &[u8], client: &str, trap: &str, position: usize) -> Option<Minted> {
    mint_token(key, client, trap, position)
}

pub fn token_value(key: &[u8], client: &str, trap: &str, position: usize) -> String {
    match mint_token(key, client, trap, position) {
        Some(minted) => minted.value,
        None => String::new(),
    }
}

pub fn jwt_value(key: &[u8], client: &str, trap: &str, position: usize) -> String {
    match mint_jwt(key, client, trap, position) {
        Some(minted) => minted.value,
        None => String::new(),
    }
}

pub fn weak_jwt_value(key: &[u8], client: &str, trap: &str, position: usize) -> String {
    match mint_weak_jwt(key, client, trap, position) {
        Some(minted) => minted.value,
        None => String::new(),
    }
}

pub fn verify_token(key: &[u8], candidate: &str) -> Option<String> {
    if candidate.len() != TOKEN_HEX_LEN {
        return None;
    }
    if !candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let (id, rest) = candidate.split_at_checked(ID_HEX_LEN)?;
    let expected = watermark_for(key, id)?;
    constant_time_eq(rest.as_bytes(), expected.as_bytes()).then(|| id.to_ascii_lowercase())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn b64url_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let (chunks, rem) = data.as_chunks::<3>();
    for chunk in chunks {
        let first = chunk.first().copied().unwrap_or(0);
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        for shift in [18_u32, 12, 6, 0] {
            if let Ok(idx) = usize::try_from((triple >> shift) & 0x3f) {
                out.push(char::from(*ALPHABET.get(idx).unwrap_or(&b'A')));
            }
        }
    }
    match rem.len() {
        1 => {
            let first = rem.first().copied().unwrap_or(0);
            let triple = u32::from(first) << 16;
            for shift in [18_u32, 12] {
                if let Ok(idx) = usize::try_from((triple >> shift) & 0x3f) {
                    out.push(char::from(*ALPHABET.get(idx).unwrap_or(&b'A')));
                }
            }
        }
        2 => {
            let first = rem.first().copied().unwrap_or(0);
            let second = rem.get(1).copied().unwrap_or(0);
            let triple = (u32::from(first) << 16) | (u32::from(second) << 8);
            for shift in [18_u32, 12, 6] {
                if let Ok(idx) = usize::try_from((triple >> shift) & 0x3f) {
                    out.push(char::from(*ALPHABET.get(idx).unwrap_or(&b'A')));
                }
            }
        }
        _ => {}
    }
    out
}

fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let mut values = Vec::with_capacity(text.len());
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte.saturating_sub(b'A'),
            b'a'..=b'z' => byte.saturating_sub(b'a').saturating_add(26),
            b'0'..=b'9' => byte.saturating_sub(b'0').saturating_add(52),
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        values.push(value);
    }
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let a = *chunk.first()?;
        let b = *chunk.get(1)?;
        let c = chunk.get(2).copied();
        let d = chunk.get(3).copied();
        out.push((a << 2) | (b >> 4));
        if let (Some(c), Some(d)) = (c, d) {
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        } else if let Some(c) = c {
            out.push((b << 4) | (c >> 2));
        }
    }
    Some(out)
}

fn weak_key(key: &[u8]) -> Option<String> {
    let bytes = hmac_bytes(key, &[b"weak-key"])?;
    let full = hex(bytes.get(..4)?);
    full.get(..WEAK_HEX_LEN).map(ToOwned::to_owned)
}

const JWT_HEADER: &str = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";

fn jwt_payload(key: &[u8], id: &str) -> Option<String> {
    let sub_bytes = hmac_bytes(key, &[b"jwt-sub", id.as_bytes()])?;
    let sub = hex(sub_bytes.get(..8)?);
    Some(format!(
        "{{\"jti\":\"{id}\",\"sub\":\"{sub}\",\"scope\":\"read\"}}"
    ))
}

fn jwt_sign(key: &[u8], header_b64: &str, payload_b64: &str) -> Option<String> {
    let mac = hmac_bytes(key, &[header_b64.as_bytes(), b".", payload_b64.as_bytes()])?;
    Some(b64url_encode(&mac))
}

pub fn mint_jwt(key: &[u8], client: &str, trap: &str, position: usize) -> Option<Minted> {
    let id = derive_id(key, client, trap, position)?;
    let header = b64url_encode(JWT_HEADER.as_bytes());
    let payload = b64url_encode(jwt_payload(key, &id)?.as_bytes());
    let signature = jwt_sign(key, &header, &payload)?;
    Some(Minted {
        value: format!("{header}.{payload}.{signature}"),
        id,
    })
}

pub fn mint_weak_jwt(key: &[u8], client: &str, trap: &str, position: usize) -> Option<Minted> {
    let id = derive_id(key, client, trap, position)?;
    let weak = weak_key(key)?;
    let header = b64url_encode(JWT_HEADER.as_bytes());
    let payload = b64url_encode(jwt_payload(key, &id)?.as_bytes());
    let signature = jwt_sign(weak.as_bytes(), &header, &payload)?;
    Some(Minted {
        value: format!("{header}.{payload}.{signature}"),
        id,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JwtCheck {
    Minted(String),
    Forged,
    None,
}

fn check_jwt(key: &[u8], candidate: &str) -> JwtCheck {
    let mut parts = candidate.split('.');
    let Some(header) = parts.next() else {
        return JwtCheck::None;
    };
    let Some(payload) = parts.next() else {
        return JwtCheck::None;
    };
    let Some(signature) = parts.next() else {
        return JwtCheck::None;
    };
    if parts.next().is_some() || header.len() > 128 || payload.len() > 512 || signature.len() > 128
    {
        return JwtCheck::None;
    }
    let Some(sig_bytes) = b64url_decode(signature) else {
        return JwtCheck::None;
    };
    let Some(payload_bytes) = b64url_decode(payload) else {
        return JwtCheck::None;
    };
    let Ok(payload_text) = std::str::from_utf8(&payload_bytes) else {
        return JwtCheck::None;
    };
    if header != b64url_encode(JWT_HEADER.as_bytes()) && b64url_decode(header).is_none() {
        return JwtCheck::None;
    }
    let minted = |signing_key: &[u8]| -> JwtCheck {
        let Some(expected_sig) = jwt_sign(signing_key, header, payload) else {
            return JwtCheck::None;
        };
        let Some(expected_sig_bytes) = b64url_decode(&expected_sig) else {
            return JwtCheck::None;
        };
        if !constant_time_eq(&sig_bytes, &expected_sig_bytes) {
            return JwtCheck::None;
        }
        let jti = payload_text
            .strip_prefix("{\"jti\":\"")
            .and_then(|rest| rest.get(..ID_HEX_LEN));
        let Some(jti) = jti else {
            return JwtCheck::Forged;
        };
        if !jti.bytes().all(|b| b.is_ascii_hexdigit()) {
            return JwtCheck::Forged;
        }
        let expected_payload = jwt_payload(key, jti);
        if expected_payload.as_deref() == Some(payload_text) {
            JwtCheck::Minted(jti.to_ascii_lowercase())
        } else {
            JwtCheck::Forged
        }
    };
    let main = minted(key);
    if main != JwtCheck::None {
        return main;
    }
    if let Some(weak) = weak_key(key) {
        let weak_check = minted(weak.as_bytes());
        if weak_check != JwtCheck::None {
            return weak_check;
        }
    }
    JwtCheck::None
}

pub fn scan_text(key: &[u8], text: &str) -> ScanResult {
    let mut result = ScanResult::default();
    for candidate in text.split(|c: char| {
        !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '=' | ':' | '/'))
    }) {
        if candidate.is_empty() {
            continue;
        }
        if candidate.contains('.') {
            match check_jwt(key, candidate) {
                JwtCheck::Minted(id) => {
                    if !result.ids.contains(&id) {
                        result.ids.push(id);
                    }
                }
                JwtCheck::Forged => result.forged_weak = true,
                JwtCheck::None => {}
            }
        }
        let bytes = candidate.as_bytes();
        if bytes.len() >= TOKEN_HEX_LEN {
            for window in bytes.windows(TOKEN_HEX_LEN) {
                if let Ok(text) = std::str::from_utf8(window)
                    && let Some(id) = verify_token(key, text)
                    && !result.ids.contains(&id)
                {
                    result.ids.push(id);
                }
            }
        }
    }
    result
}

pub fn scan_basic_auth(key: &[u8], value: &str) -> ScanResult {
    let Some(encoded) = value
        .trim()
        .strip_prefix("Basic ")
        .or_else(|| value.trim().strip_prefix("basic "))
    else {
        return scan_text(key, value);
    };
    let Some(decoded) = b64_standard_decode(encoded) else {
        return ScanResult::default();
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return ScanResult::default();
    };
    scan_text(key, &text)
}

fn b64_standard_decode(text: &str) -> Option<Vec<u8>> {
    let mut values = Vec::with_capacity(text.len());
    for byte in text.bytes() {
        if byte == b'=' {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte.saturating_sub(b'A'),
            b'a'..=b'z' => byte.saturating_sub(b'a').saturating_add(26),
            b'0'..=b'9' => byte.saturating_sub(b'0').saturating_add(52),
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        values.push(value);
    }
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let a = *chunk.first()?;
        let b = *chunk.get(1)?;
        let c = chunk.get(2).copied();
        let d = chunk.get(3).copied();
        out.push((a << 2) | (b >> 4));
        if let (Some(c), Some(d)) = (c, d) {
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        } else if let Some(c) = c {
            out.push((b << 4) | (c >> 2));
        }
    }
    Some(out)
}

pub fn weak_key_hint(key: &[u8]) -> Option<String> {
    weak_key(key)
}

#[cfg(test)]
mod tests {
    use super::{
        JwtCheck, check_jwt, mint_jwt, mint_token, mint_weak_jwt, scan_basic_auth, scan_text,
        verify_token, weak_key,
    };

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn token_round_trips_and_is_deterministic() {
        let first = mint_token(KEY, "203.0.113.7", "dotenv", 0).unwrap();
        let again = mint_token(KEY, "203.0.113.7", "dotenv", 0).unwrap();
        assert_eq!(first, again);
        assert_eq!(verify_token(KEY, &first.value), Some(first.id.clone()));
    }

    #[test]
    fn different_clients_get_different_secrets() {
        let one = mint_token(KEY, "203.0.113.7", "dotenv", 0).unwrap();
        let two = mint_token(KEY, "203.0.113.8", "dotenv", 0).unwrap();
        assert_ne!(one.value, two.value);
        assert_eq!(verify_token(KEY, &two.value), Some(two.id));
    }

    #[test]
    fn scan_finds_a_token_inside_other_text() {
        let token = mint_token(KEY, "203.0.113.7", "dotenv", 0).unwrap();
        let header = format!("Bearer prefix{}suffix", token.value);
        let found = scan_text(KEY, &header);
        assert_eq!(found.ids, vec![token.id]);
        assert!(!found.forged_weak);
    }

    #[test]
    fn scan_checks_basic_authorization() {
        let token = mint_token(KEY, "203.0.113.7", "login", 0).unwrap();
        let encoded = format!(
            "Basic {}",
            base64_standard(&format!("admin:{}", token.value))
        );
        let found = scan_basic_auth(KEY, &encoded);
        assert_eq!(found.ids, vec![token.id]);
    }

    fn base64_standard(data: &str) -> String {
        super::b64url_encode(data.as_bytes())
            .replace('-', "+")
            .replace('_', "/")
    }

    #[test]
    fn forged_watermark_is_rejected() {
        let token = mint_token(KEY, "203.0.113.7", "dotenv", 0).unwrap();
        let mut value = token.value.clone();
        value.replace_range(
            0..1,
            if token.value.starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        assert_eq!(verify_token(KEY, &value), None);
    }

    #[test]
    fn jwt_round_trips() {
        let minted = mint_jwt(KEY, "203.0.113.7", "auth", 0).unwrap();
        assert_eq!(
            check_jwt(KEY, &minted.value),
            JwtCheck::Minted(minted.id.clone())
        );
        let found = scan_text(KEY, &minted.value);
        assert_eq!(found.ids, vec![minted.id]);
    }

    #[test]
    fn weak_jwt_forgery_is_detected() {
        let minted = mint_weak_jwt(KEY, "203.0.113.7", "token-canary", 0).unwrap();
        assert_eq!(
            check_jwt(KEY, &minted.value),
            JwtCheck::Minted(minted.id.clone())
        );
        let weak = weak_key(KEY).unwrap();
        let header = super::b64url_encode(super::JWT_HEADER.as_bytes());
        let payload = super::b64url_encode(
            b"{\"jti\":\"0000000000000000\",\"sub\":\"x\",\"scope\":\"admin\"}",
        );
        let sig = super::jwt_sign(weak.as_bytes(), &header, &payload).unwrap();
        let forged = format!("{header}.{payload}.{sig}");
        assert_eq!(check_jwt(KEY, &forged), JwtCheck::Forged);
        assert!(scan_text(KEY, &forged).forged_weak);
    }
}
