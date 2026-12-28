use std::{io::ErrorKind, net::SocketAddr, sync::Arc, time::Duration};

use eyre::{eyre, Result};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

use crate::{
    auth::ProxyAuth,
    connect::{self, TargetHost},
    dispatcher::{LoadBalancer, LocalEndpoint},
    stats::{ActivityTracker, MeteredStream, SourceStats},
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const READ_CHUNK_SIZE: usize = 8192;
const MAX_TRAILER_LINES: usize = 64;
const MAX_INTERIM_RESPONSES: usize = 4;

#[derive(Debug)]
pub enum HttpOutcome {
    Tunnel {
        server_stream: TcpStream,
        local_endpoint: LocalEndpoint,
        remote_addr: SocketAddr,
        target_display: String,
    },
    Completed,
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedHttpRequest {
    Connect {
        host: String,
        port: u16,
        proxy_authorization: Option<String>,
    },
    Forward {
        method: String,
        host: String,
        port: u16,
        proxy_authorization: Option<String>,
        rewritten_headers: Vec<u8>,
        content_length: u64,
        is_chunked: bool,
        client_keep_alive: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum ResponseFraming {
    Bodyless,
    Chunked,
    Fixed(u64),
    CloseDelimited,
}

#[derive(Debug)]
struct ParsedResponseHeaders {
    status_code: u16,
    content_length: Option<u64>,
    is_chunked: bool,
    raw_lines: Vec<String>,
    status_line: String,
}

pub async fn handle_http(
    client: &mut TcpStream,
    lb: &LoadBalancer,
    auth: Option<&ProxyAuth>,
    source: Option<&Arc<SourceStats>>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<HttpOutcome> {
    let mut pending = Vec::new();
    let mut handled_any = false;

    loop {
        let header_timeout = if handled_any && !idle_timeout.is_zero() {
            idle_timeout
        } else {
            connect_timeout
        };
        let Some(header_bytes) =
            read_http_headers(client, &mut pending, header_timeout, handled_any).await?
        else {
            return Ok(HttpOutcome::Completed);
        };

        let parsed = match parse_http_request(&header_bytes) {
            Ok(req) => req,
            Err(err) => {
                let _ = write_http_error(client, "400 Bad Request", &[]).await;
                return Err(err);
            }
        };

        let proxy_auth_header = match &parsed {
            ParsedHttpRequest::Connect {
                proxy_authorization,
                ..
            }
            | ParsedHttpRequest::Forward {
                proxy_authorization,
                ..
            } => proxy_authorization.as_deref(),
        };

        if let Some(expected) = auth {
            let authorized = proxy_auth_header.is_some_and(|h| expected.verify_http_basic(h));
            if !authorized {
                let _ = write_http_error(
                    client,
                    "407 Proxy Authentication Required",
                    &["Proxy-Authenticate: Basic realm=\"dispatch\""],
                )
                .await;
                return Err(eyre!("HTTP proxy authentication required or invalid"));
            }
        }

        match parsed {
            ParsedHttpRequest::Connect { host, port, .. } => {
                let target = TargetHost::Domain(host, port);
                let resolved = match connect::resolve_targets(&target, lb, connect_timeout).await {
                    Ok(addrs) => addrs,
                    Err(err) => {
                        let _ = write_http_error(client, "502 Bad Gateway", &[]).await;
                        return Err(err);
                    }
                };
                let host_key = connect::target_host_key(&target);
                let proc_name = source.map(|s| s.name());
                let (mut server_stream, local_endpoint, remote_addr) =
                    match connect::connect_with_failover(
                        &resolved,
                        host_key,
                        proc_name,
                        lb,
                        connect_timeout,
                    )
                    .await
                    {
                        Ok(connected) => connected,
                        Err(failure) => {
                            let status = if failure.kind == ErrorKind::TimedOut {
                                "504 Gateway Timeout"
                            } else {
                                "502 Bad Gateway"
                            };
                            let _ = write_http_error(client, status, &[]).await;
                            return Err(failure.report);
                        }
                    };

                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                client.flush().await?;
                if !pending.is_empty() {
                    server_stream.write_all(&pending).await?;
                    server_stream.flush().await?;
                }

                return Ok(HttpOutcome::Tunnel {
                    server_stream,
                    local_endpoint,
                    remote_addr,
                    target_display: target.to_string(),
                });
            }
            ParsedHttpRequest::Forward {
                method,
                host,
                port,
                rewritten_headers,
                content_length,
                is_chunked,
                client_keep_alive,
                ..
            } => {
                handled_any = true;
                let target = TargetHost::Domain(host, port);

                let resolved = match connect::resolve_targets(&target, lb, connect_timeout).await {
                    Ok(addrs) => addrs,
                    Err(err) => {
                        let _ = write_http_error(client, "502 Bad Gateway", &[]).await;
                        return Err(err);
                    }
                };

                let host_key = connect::target_host_key(&target);
                let proc_name = source.map(|s| s.name());
                let (server_stream, local_endpoint, remote_addr) =
                    match connect::connect_with_failover(
                        &resolved,
                        host_key,
                        proc_name,
                        lb,
                        connect_timeout,
                    )
                    .await
                    {
                        Ok(connected) => connected,
                        Err(failure) => {
                            let status = if failure.kind == ErrorKind::TimedOut {
                                "504 Gateway Timeout"
                            } else {
                                "502 Bad Gateway"
                            };
                            let _ = write_http_error(client, status, &[]).await;
                            return Err(failure.report);
                        }
                    };

                tracing::info!(
                    "HTTP {} {} -> {} via {} ({})",
                    method,
                    target,
                    remote_addr,
                    local_endpoint.label,
                    local_endpoint.ip
                );

                if let Some(src_stats) = source {
                    src_stats.set_last_host(&target.to_string());
                }
                let stats = lb.stats().get(local_endpoint.ip);
                let activity = ActivityTracker::new();
                let mut metered_server = MeteredStream::with_tracking(
                    server_stream,
                    stats,
                    source.cloned(),
                    Some(activity.clone()),
                );

                metered_server.write_all(&rewritten_headers).await?;
                if is_chunked {
                    relay_chunked(client, &mut pending, &mut metered_server, connect_timeout)
                        .await?;
                } else if content_length > 0 {
                    relay_fixed(
                        client,
                        &mut pending,
                        &mut metered_server,
                        content_length,
                        connect_timeout,
                    )
                    .await?;
                }
                metered_server.flush().await?;

                let mut resp_pending = Vec::new();
                let mut resp_opt = None;
                for _ in 0..MAX_INTERIM_RESPONSES {
                    let resp_header_bytes = read_http_headers(
                        &mut metered_server,
                        &mut resp_pending,
                        connect_timeout,
                        false,
                    )
                    .await?
                    .ok_or_else(|| {
                        eyre!("Upstream closed connection before sending HTTP response")
                    })?;

                    let candidate = parse_response_headers(&resp_header_bytes)?;
                    if (100..200).contains(&candidate.status_code) && candidate.status_code != 101 {
                        client.write_all(&resp_header_bytes).await?;
                        client.flush().await?;
                        continue;
                    }
                    resp_opt = Some(candidate);
                    break;
                }
                let resp = resp_opt
                    .ok_or_else(|| eyre!("Upstream sent too many interim 1xx HTTP responses"))?;
                let framing = determine_response_framing(&method, &resp);
                let can_keep_alive =
                    client_keep_alive && !matches!(framing, ResponseFraming::CloseDelimited);

                let rewritten_resp = rewrite_response_headers(&resp, can_keep_alive);
                client.write_all(&rewritten_resp).await?;

                match framing {
                    ResponseFraming::Bodyless => {}
                    ResponseFraming::Chunked => {
                        relay_chunked(
                            &mut metered_server,
                            &mut resp_pending,
                            client,
                            connect_timeout,
                        )
                        .await?;
                    }
                    ResponseFraming::Fixed(len) => {
                        relay_fixed(
                            &mut metered_server,
                            &mut resp_pending,
                            client,
                            len,
                            connect_timeout,
                        )
                        .await?;
                    }
                    ResponseFraming::CloseDelimited => {
                        if !resp_pending.is_empty() {
                            client.write_all(&resp_pending).await?;
                            resp_pending.clear();
                        }
                        if idle_timeout.is_zero() {
                            tokio::io::copy(&mut metered_server, client).await?;
                        } else {
                            let check_step = (idle_timeout / 4)
                                .clamp(Duration::from_millis(50), Duration::from_secs(5));
                            let idle_fut = async {
                                loop {
                                    tokio::time::sleep(check_step).await;
                                    if activity.idle_duration() >= idle_timeout {
                                        return;
                                    }
                                }
                            };
                            tokio::select! {
                                res = tokio::io::copy(&mut metered_server, client) => {
                                    res?;
                                }
                                _ = idle_fut => {
                                    tracing::debug!(
                                        "Closing idle close-delimited HTTP response after {:?}",
                                        idle_timeout
                                    );
                                }
                            }
                        }
                    }
                }
                client.flush().await?;

                if !can_keep_alive {
                    let _ = client.shutdown().await;
                    return Ok(HttpOutcome::Completed);
                }
            }
        }
    }
}

async fn read_http_headers<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    timeout: Duration,
    allow_eof: bool,
) -> Result<Option<Vec<u8>>> {
    if let Some(end) = find_header_end(pending) {
        let rest = pending.split_off(end);
        let headers = std::mem::replace(pending, rest);
        return Ok(Some(headers));
    }

    let mut chunk = [0u8; READ_CHUNK_SIZE];

    let read_fut = async {
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                if allow_eof && pending.is_empty() {
                    return Ok(None);
                }
                return Err(eyre!(
                    "Connection closed before receiving full HTTP headers"
                ));
            }
            pending.extend_from_slice(&chunk[..n]);

            if let Some(end) = find_header_end(pending) {
                let rest = pending.split_off(end);
                let headers = std::mem::replace(pending, rest);
                return Ok(Some(headers));
            }

            if pending.len() > MAX_HEADER_BYTES {
                return Err(eyre!(
                    "HTTP headers exceeded maximum allowed size ({} bytes)",
                    MAX_HEADER_BYTES
                ));
            }
        }
    };

    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| eyre!("Timed out after {:?} reading HTTP headers", timeout))?
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2)
        .position(|window| window == b"\r\n")
        .map(|pos| pos + 2)
}

async fn read_line_buffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if let Some(end) = find_crlf(pending) {
        let rest = pending.split_off(end);
        return Ok(std::mem::replace(pending, rest));
    }

    let mut chunk = [0u8; 1024];
    tokio::time::timeout(timeout, async {
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                return Err(eyre!("Unexpected EOF while reading HTTP chunk line"));
            }
            pending.extend_from_slice(&chunk[..n]);
            if let Some(end) = find_crlf(pending) {
                let rest = pending.split_off(end);
                return Ok(std::mem::replace(pending, rest));
            }
            if pending.len() > MAX_HEADER_BYTES {
                return Err(eyre!("HTTP chunk line exceeded maximum allowed size"));
            }
        }
    })
    .await
    .map_err(|_| eyre!("Timed out after {:?} reading HTTP chunk line", timeout))?
}

async fn relay_fixed<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    writer: &mut W,
    mut remaining: u64,
    timeout: Duration,
) -> Result<()> {
    if !pending.is_empty() {
        let take = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(pending.len());
        writer.write_all(&pending[..take]).await?;
        pending.drain(..take);
        remaining -= take as u64;
    }

    let mut buf = [0u8; READ_CHUNK_SIZE];
    while remaining > 0 {
        let to_read = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = tokio::time::timeout(timeout, reader.read(&mut buf[..to_read]))
            .await
            .map_err(|_| eyre!("Timed out after {:?} relaying HTTP body", timeout))??;
        if n == 0 {
            return Err(eyre!(
                "Unexpected EOF while relaying HTTP body ({remaining} bytes remaining)"
            ));
        }
        writer.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }

    Ok(())
}

async fn relay_chunked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    writer: &mut W,
    timeout: Duration,
) -> Result<()> {
    loop {
        let size_line = read_line_buffered(reader, pending, timeout).await?;
        writer.write_all(&size_line).await?;

        let size_text = std::str::from_utf8(&size_line)
            .map_err(|_| eyre!("Invalid UTF-8 in HTTP chunk size line"))?
            .trim();
        let hex_part = size_text
            .split_once(';')
            .map_or(size_text, |(h, _)| h)
            .trim();
        let chunk_size = u64::from_str_radix(hex_part, 16)
            .map_err(|_| eyre!("Invalid HTTP chunk size `{}`", hex_part))?;

        if chunk_size == 0 {
            let mut trailer_count = 0usize;
            loop {
                trailer_count += 1;
                if trailer_count > MAX_TRAILER_LINES {
                    return Err(eyre!("HTTP chunked trailers exceeded maximum line count"));
                }
                let trailer = read_line_buffered(reader, pending, timeout).await?;
                writer.write_all(&trailer).await?;
                if trailer == b"\r\n" {
                    return Ok(());
                }
            }
        }

        // Relay chunk payload plus trailing CRLF.
        let total = chunk_size
            .checked_add(2)
            .ok_or_else(|| eyre!("HTTP chunk size overflow"))?;
        relay_fixed(reader, pending, writer, total, timeout).await?;
    }
}

fn header_contains_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn parse_http_request(header_bytes: &[u8]) -> Result<ParsedHttpRequest> {
    let text = std::str::from_utf8(header_bytes)
        .map_err(|_| eyre!("HTTP request headers are not valid UTF-8"))?;

    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| eyre!("Missing HTTP request line"))?;

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| eyre!("Missing HTTP method in request line `{}`", request_line))?;
    let target = parts
        .next()
        .ok_or_else(|| eyre!("Missing HTTP target in request line `{}`", request_line))?;
    let version = parts
        .next()
        .ok_or_else(|| eyre!("Missing HTTP version in request line `{}`", request_line))?;

    if !version.starts_with("HTTP/") {
        return Err(eyre!("Unsupported HTTP version `{}`", version));
    }

    let raw_headers: Vec<&str> = lines.take_while(|line| !line.is_empty()).collect();

    let proxy_authorization = raw_headers.iter().find_map(|line| {
        let (name, val) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("proxy-authorization")
            .then(|| val.trim().to_string())
    });

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(target, 443)?;
        return Ok(ParsedHttpRequest::Connect {
            host,
            port,
            proxy_authorization,
        });
    }

    let (host, port, origin_path) = if let Some(parsed) = parse_absolute_http_url(target)? {
        parsed
    } else {
        let host_value = raw_headers
            .iter()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("host")
                    .then_some(val.trim())
            })
            .ok_or_else(|| eyre!("Missing Host header for HTTP proxy request"))?;
        let (host, port) = parse_authority(host_value, 80)?;
        (host, port, target.to_string())
    };

    let mut client_keep_alive = !version.eq_ignore_ascii_case("HTTP/1.0");
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;

    let mut rewritten = String::with_capacity(header_bytes.len() + 32);
    rewritten.push_str(method);
    rewritten.push(' ');
    rewritten.push_str(&origin_path);
    rewritten.push(' ');
    rewritten.push_str(version);
    rewritten.push_str("\r\n");

    for line in raw_headers {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("proxy-authorization") {
                continue;
            }
            if trimmed_name.eq_ignore_ascii_case("proxy-connection")
                || trimmed_name.eq_ignore_ascii_case("connection")
            {
                if header_contains_token(val, "close") {
                    client_keep_alive = false;
                } else if version.eq_ignore_ascii_case("HTTP/1.0")
                    && header_contains_token(val, "keep-alive")
                {
                    client_keep_alive = true;
                }
                continue;
            }
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                let parsed_len = val
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| eyre!("Invalid Content-Length header `{}`", val.trim()))?;
                if let Some(prev) = content_length {
                    if prev != parsed_len {
                        return Err(eyre!("Conflicting duplicate Content-Length headers"));
                    }
                }
                content_length = Some(parsed_len);
            }
            if trimmed_name.eq_ignore_ascii_case("transfer-encoding")
                && header_contains_token(val, "chunked")
            {
                is_chunked = true;
            }
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }

    if is_chunked && content_length.is_some() {
        return Err(eyre!(
            "Invalid HTTP request: both Transfer-Encoding: chunked and Content-Length present"
        ));
    }

    // Always close the upstream connection after one response so each request can be load-balanced,
    // while keeping the client socket alive when requested.
    rewritten.push_str("Connection: close\r\n\r\n");

    Ok(ParsedHttpRequest::Forward {
        method: method.to_string(),
        host,
        port,
        proxy_authorization,
        rewritten_headers: rewritten.into_bytes(),
        content_length: content_length.unwrap_or(0),
        is_chunked,
        client_keep_alive,
    })
}

fn parse_response_headers(header_bytes: &[u8]) -> Result<ParsedResponseHeaders> {
    let text = std::str::from_utf8(header_bytes)
        .map_err(|_| eyre!("HTTP response headers are not valid UTF-8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| eyre!("Missing HTTP response status line"))?
        .to_string();

    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| eyre!("Invalid HTTP status line `{}`", status_line))?;

    let mut content_length = None;
    let mut is_chunked = false;
    let mut raw_lines = Vec::new();

    for line in lines.take_while(|line| !line.is_empty()) {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("content-length") {
                let parsed_len = val
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| eyre!("Invalid response Content-Length `{}`", val.trim()))?;
                if let Some(prev) = content_length {
                    if prev != parsed_len {
                        return Err(eyre!(
                            "Conflicting duplicate response Content-Length headers"
                        ));
                    }
                }
                content_length = Some(parsed_len);
            } else if trimmed.eq_ignore_ascii_case("transfer-encoding")
                && header_contains_token(val, "chunked")
            {
                is_chunked = true;
            }
        }
        raw_lines.push(line.to_string());
    }

    Ok(ParsedResponseHeaders {
        status_code,
        content_length,
        is_chunked,
        raw_lines,
        status_line,
    })
}

fn determine_response_framing(method: &str, resp: &ParsedResponseHeaders) -> ResponseFraming {
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&resp.status_code)
        || resp.status_code == 204
        || resp.status_code == 304
    {
        return ResponseFraming::Bodyless;
    }
    if resp.is_chunked {
        return ResponseFraming::Chunked;
    }
    if let Some(len) = resp.content_length {
        return ResponseFraming::Fixed(len);
    }
    ResponseFraming::CloseDelimited
}

fn rewrite_response_headers(resp: &ParsedResponseHeaders, keep_alive: bool) -> Vec<u8> {
    let mut out = String::with_capacity(256);
    out.push_str(&resp.status_line);
    out.push_str("\r\n");

    for line in &resp.raw_lines {
        if let Some((name, _)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("connection")
                || trimmed.eq_ignore_ascii_case("proxy-connection")
            {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }

    if keep_alive {
        out.push_str("Connection: keep-alive\r\n\r\n");
    } else {
        out.push_str("Connection: close\r\n\r\n");
    }
    out.into_bytes()
}

fn parse_absolute_http_url(target: &str) -> Result<Option<(String, u16, String)>> {
    let Some(prefix) = target.get(..7) else {
        return Ok(None);
    };
    if !prefix.eq_ignore_ascii_case("http://") {
        return Ok(None);
    }

    let rest = &target[7..];
    let split_idx = rest.find(['/', '?', '#']);
    let (authority, origin_path) = match split_idx {
        Some(idx) => {
            let (auth, path) = rest.split_at(idx);
            let normalized = if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            };
            (auth, normalized)
        }
        None => (rest, "/".to_string()),
    };

    let (host, port) = parse_authority(authority, 80)?;
    Ok(Some((host, port, origin_path)))
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return Err(eyre!("Empty host authority in HTTP request"));
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after_bracket) = rest
            .split_once(']')
            .ok_or_else(|| eyre!("Unclosed IPv6 literal `{}`", authority))?;
        if host.is_empty() {
            return Err(eyre!("Empty IPv6 host in `{}`", authority));
        }
        if after_bracket.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        let port_str = after_bracket
            .strip_prefix(':')
            .ok_or_else(|| eyre!("Invalid IPv6 authority `{}`", authority))?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| eyre!("Invalid port `{}` in `{}`", port_str, authority))?;
        return Ok((host.to_string(), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Ok((authority.to_string(), default_port));
        }
        if host.is_empty() {
            return Err(eyre!("Empty host in `{}`", authority));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| eyre!("Invalid port `{}` in `{}`", port_str, authority))?;
        return Ok((host.to_string(), port));
    }

    Ok((authority.to_string(), default_port))
}

async fn write_http_error(
    client: &mut TcpStream,
    status: &str,
    extra_headers: &[&str],
) -> std::io::Result<()> {
    let mut response = format!("HTTP/1.1 {status}\r\n");
    for header in extra_headers {
        response.push_str(header);
        response.push_str("\r\n");
    }
    response.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    client.write_all(response.as_bytes()).await?;
    client.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_connect_domain_and_ipv6() {
        let req = b"CONNECT cdn.epicgames.com:443 HTTP/1.1\r\nHost: cdn.epicgames.com:443\r\n\r\n";
        assert_eq!(
            parse_http_request(req).unwrap(),
            ParsedHttpRequest::Connect {
                host: "cdn.epicgames.com".into(),
                port: 443,
                proxy_authorization: None,
            }
        );

        let ipv6_req = b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n";
        assert_eq!(
            parse_http_request(ipv6_req).unwrap(),
            ParsedHttpRequest::Connect {
                host: "2001:db8::1".into(),
                port: 443,
                proxy_authorization: None,
            }
        );
    }

    #[test]
    fn parses_and_rewrites_plain_http_proxy_request_with_keep_alive_and_auth() {
        let raw = b"POST http://example.com:8080/upload?a=1 HTTP/1.1\r\n\
Host: example.com:8080\r\n\
Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\
Proxy-Connection: keep-alive\r\n\
Content-Length: 42\r\n\
User-Agent: test\r\n\r\n";

        match parse_http_request(raw).unwrap() {
            ParsedHttpRequest::Forward {
                method,
                host,
                port,
                proxy_authorization,
                rewritten_headers,
                content_length,
                is_chunked,
                client_keep_alive,
            } => {
                assert_eq!(method, "POST");
                assert_eq!(host, "example.com");
                assert_eq!(port, 8080);
                assert_eq!(
                    proxy_authorization.as_deref(),
                    Some("Basic YWxpY2U6c2VjcmV0")
                );
                assert_eq!(content_length, 42);
                assert!(!is_chunked);
                assert!(client_keep_alive);
                let text = String::from_utf8(rewritten_headers).unwrap();
                assert!(text.starts_with("POST /upload?a=1 HTTP/1.1\r\n"));
                assert!(!text.to_ascii_lowercase().contains("proxy-connection:"));
                assert!(!text.to_ascii_lowercase().contains("proxy-authorization:"));
                assert!(text.ends_with("\r\nConnection: close\r\n\r\n"));
            }
            other => panic!("expected Forward, got {:?}", other),
        }
    }

    #[test]
    fn detects_response_framing_modes() {
        let fixed =
            parse_response_headers(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n").unwrap();
        assert_eq!(
            determine_response_framing("GET", &fixed),
            ResponseFraming::Fixed(10)
        );
        assert_eq!(
            determine_response_framing("HEAD", &fixed),
            ResponseFraming::Bodyless
        );

        let chunked =
            parse_response_headers(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap();
        assert_eq!(
            determine_response_framing("GET", &chunked),
            ResponseFraming::Chunked
        );

        let close_delimited = parse_response_headers(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        assert_eq!(
            determine_response_framing("GET", &close_delimited),
            ResponseFraming::CloseDelimited
        );
    }

    #[test]
    fn rejects_malformed_request() {
        assert!(parse_http_request(b"GARBAGE\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET /relative HTTP/1.1\r\n\r\n").is_err());
        assert!(
            parse_http_request(
                b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nContent-Length: abc\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            parse_http_request(
                b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            parse_http_request(
                b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn relay_chunked_rejects_overflow_size() {
        let mut input = std::io::Cursor::new(b"ffffffffffffffff\r\n".to_vec());
        let mut pending = Vec::new();
        let mut out = Vec::new();
        let err = relay_chunked(&mut input, &mut pending, &mut out, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("overflow"));
    }
}
