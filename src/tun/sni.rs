/// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello record.
///
/// Returns `None` if `data` is not a TLS handshake record, is truncated, or does not
/// contain a valid `server_name` extension. Strictly bounds-checked and panic-free.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type (1) + version (2) + length (2)
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record_end = 5usize.checked_add(record_len)?.min(data.len());
    let hs = data.get(5..record_end)?;

    // Handshake header: msg_type (1) + length (3)
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = 4usize.checked_add(hs_len)?.min(hs.len());
    let body = hs.get(4..body_end)?;

    // ClientVersion (2) + Random (32)
    let mut pos = 34usize;
    if body.len() <= pos {
        return None;
    }

    // SessionID: length (1) + bytes
    let session_id_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;

    // CipherSuites: length (2) + bytes
    let cs_bytes = body.get(pos..pos.checked_add(2)?)?;
    let cs_len = u16::from_be_bytes([cs_bytes[0], cs_bytes[1]]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;

    // CompressionMethods: length (1) + bytes
    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    // Extensions: length (2) + list
    let ext_len_bytes = body.get(pos..pos.checked_add(2)?)?;
    let ext_total_len = u16::from_be_bytes([ext_len_bytes[0], ext_len_bytes[1]]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total_len)?.min(body.len());

    while pos.checked_add(4)? <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        let data_end = pos.checked_add(ext_len)?;
        if data_end > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            let ext_data = &body[pos..data_end];
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list_end = 2usize.checked_add(list_len)?.min(ext_data.len());
            let mut ep = 2usize;
            while ep.checked_add(3)? <= list_end {
                let name_type = ext_data[ep];
                let name_len = u16::from_be_bytes([ext_data[ep + 1], ext_data[ep + 2]]) as usize;
                ep += 3;
                let name_end = ep.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0x00 {
                    let raw = std::str::from_utf8(&ext_data[ep..name_end]).ok()?;
                    if is_valid_sni_hostname(raw) {
                        return Some(raw.to_ascii_lowercase());
                    }
                    return None;
                }
                ep = name_end;
            }
            return None;
        }
        pos = data_end;
    }

    None
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_valid_sni_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let mut ext_data = Vec::new();
            let list_len = (1 + 2 + hb.len()) as u16;
            ext_data.extend_from_slice(&list_len.to_be_bytes());
            ext_data.push(0x00); // host_name
            ext_data.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            ext_data.extend_from_slice(hb);

            extensions.extend_from_slice(&0x0000u16.to_be_bytes());
            extensions.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&ext_data);
        }
        // Dummy ALPN-like extension after/before
        extensions.extend_from_slice(&0x0017u16.to_be_bytes()); // extended_master_secret
        extensions.extend_from_slice(&0u16.to_be_bytes());

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0); // Session ID length
        body.extend_from_slice(&2u16.to_be_bytes()); // CipherSuites length
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // CompressionMethods length
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer version
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_valid_sni_and_lowercases() {
        let pkt = build_client_hello(Some("Cache1-PAR1.SteamContent.com"));
        assert_eq!(
            extract_tls_sni(&pkt).as_deref(),
            Some("cache1-par1.steamcontent.com")
        );
    }

    #[test]
    fn returns_none_without_sni_extension() {
        let pkt = build_client_hello(None);
        assert_eq!(extract_tls_sni(&pkt), None);
    }

    #[test]
    fn returns_none_for_non_tls_payloads() {
        assert_eq!(
            extract_tls_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            None
        );
        assert_eq!(extract_tls_sni(b"SSH-2.0-OpenSSH_9.6\r\n"), None);
        assert_eq!(extract_tls_sni(&[]), None);
    }

    #[test]
    fn handles_truncated_and_malformed_records_safely() {
        let pkt = build_client_hello(Some("example.com"));
        for cut in 0..pkt.len() {
            let _ = extract_tls_sni(&pkt[..cut]);
        }
        // Invalid extension length exceeding buffer
        let mut bad = pkt.clone();
        let last = bad.len() - 1;
        bad[last] = 0xFF;
        let _ = extract_tls_sni(&bad);
    }
}
