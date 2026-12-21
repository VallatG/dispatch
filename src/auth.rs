use std::fmt::{Debug, Formatter};

#[derive(Clone)]
pub struct ProxyAuth {
    username: String,
    password: String,
}

impl Debug for ProxyAuth {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

impl ProxyAuth {
    pub fn new(username: String, password: String) -> Self {
        Self { username, password }
    }

    pub fn verify(&self, username: &str, password: &str) -> bool {
        let user_ok = ct_eq(self.username.as_bytes(), username.as_bytes());
        let pass_ok = ct_eq(self.password.as_bytes(), password.as_bytes());
        user_ok & pass_ok
    }

    pub fn verify_http_basic(&self, header_value: &str) -> bool {
        let trimmed = header_value.trim();
        let Some(scheme) = trimmed.get(..6) else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic ") {
            return false;
        }
        let encoded = trimmed[6..].trim();
        let Some(decoded_bytes) = decode_base64(encoded) else {
            return false;
        };
        let Ok(decoded) = std::str::from_utf8(&decoded_bytes) else {
            return false;
        };
        let Some((user, pass)) = decoded.split_once(':') else {
            return false;
        };
        self.verify(user, pass)
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let chunks = bytes.as_chunks::<4>().0;
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;

        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {
                out.push((v0 << 2) | (v1 >> 4));
            }
            (b'=', _) => return None,
            (c2, b'=') if is_last => {
                let v2 = b64_val(c2)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            (c2, c3) => {
                let v2 = b64_val(c2)?;
                let v3 = b64_val(c3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_accepts_exact_credentials_only() {
        let auth = ProxyAuth::new("alice".into(), "s3cr:et".into());
        assert!(auth.verify("alice", "s3cr:et"));
        assert!(!auth.verify("alice", "wrong"));
        assert!(!auth.verify("bob", "s3cr:et"));
        assert!(!auth.verify("alice", "s3cr:et2"));
    }

    #[test]
    fn decode_base64_handles_padding_and_rejects_invalid() {
        assert_eq!(
            decode_base64("YWxpY2U6czNjcjpldA==").unwrap(),
            b"alice:s3cr:et"
        );
        assert_eq!(decode_base64("YWJj").unwrap(), b"abc");
        assert_eq!(decode_base64("YQ==").unwrap(), b"a");
        assert_eq!(decode_base64("YWI=").unwrap(), b"ab");
        assert!(decode_base64("").is_none());
        assert!(decode_base64("abc").is_none());
        assert!(decode_base64("a=aa").is_none());
        assert!(decode_base64("!!!!").is_none());
    }

    #[test]
    fn verify_http_basic_header() {
        let auth = ProxyAuth::new("alice".into(), "s3cr:et".into());
        assert!(auth.verify_http_basic("Basic YWxpY2U6czNjcjpldA=="));
        assert!(auth.verify_http_basic("basic   YWxpY2U6czNjcjpldA== "));
        assert!(!auth.verify_http_basic("Bearer YWxpY2U6czNjcjpldA=="));
        assert!(!auth.verify_http_basic("Basic !!!"));
        assert!(!auth.verify_http_basic("Basic YWxpY2U6d3Jvbmc="));
    }

    #[test]
    fn debug_redacts_password() {
        let auth = ProxyAuth::new("alice".into(), "super-secret".into());
        let rendered = format!("{auth:?}");
        assert!(rendered.contains("alice"));
        assert!(!rendered.contains("super-secret"));
    }
}
