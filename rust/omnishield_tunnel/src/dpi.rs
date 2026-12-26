use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub const TLS_RECORD_HEADER_SIZE: usize = 5;
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
pub const MAX_TLS_RECORD_TOTAL: usize = TLS_RECORD_HEADER_SIZE + MAX_TLS_RECORD_PAYLOAD;
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const EXTENSION_TYPE_SERVER_NAME: u16 = 0x0000;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0x00;
const HOST_OBFUSCATED: &[u8; 4] = b"hOsT";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassMode {
    TlsRecordAndTcpSplit = 0,
    TlsRecordSplit = 1,
    TcpChunkSplit = 2,
    None = 3,
}

impl BypassMode {
    pub fn from_int(value: i32) -> Self {
        match value {
            0 => Self::TlsRecordAndTcpSplit,
            1 => Self::TlsRecordSplit,
            2 => Self::TcpChunkSplit,
            3 => Self::None,
            _ => Self::TlsRecordAndTcpSplit,
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::TlsRecordAndTcpSplit => "Record + TCP",
            Self::TlsRecordSplit => "Record Split",
            Self::TcpChunkSplit => "TCP Split",
            Self::None => "None",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainRuleMode {
    AllExceptExcluded = 0,
    OnlyIncluded = 1,
}

impl DomainRuleMode {
    pub fn from_int(value: i32) -> Self {
        match value {
            1 => Self::OnlyIncluded,
            _ => Self::AllExceptExcluded,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub bypass_mode: BypassMode,
    pub tcp_chunk_size: usize,
    pub chunk_delay_ms: u64,
    pub http_header_bypass: bool,
    pub block_quic: bool,
    pub domain_rule_mode: DomainRuleMode,
    pub domain_rules: Vec<String>,
    pub enable_logs: bool,
}

impl TunnelConfig {
    pub const fn default_const() -> Self {
        Self {
            bypass_mode: BypassMode::TlsRecordAndTcpSplit,
            tcp_chunk_size: 2,
            chunk_delay_ms: 0,
            http_header_bypass: true,
            block_quic: true,
            domain_rule_mode: DomainRuleMode::AllExceptExcluded,
            domain_rules: Vec::new(),
            enable_logs: true,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_raw(
        bypass_mode: i32,
        tcp_chunk_size: i32,
        chunk_delay_ms: i32,
        http_header_bypass: bool,
        block_quic: bool,
        domain_rule_mode: i32,
        domain_rules_raw: &str,
        enable_logs: bool,
    ) -> Self {
        Self {
            bypass_mode: BypassMode::from_int(bypass_mode),
            tcp_chunk_size: tcp_chunk_size.clamp(1, 64) as usize,
            chunk_delay_ms: chunk_delay_ms.clamp(0, 100) as u64,
            http_header_bypass,
            block_quic,
            domain_rule_mode: DomainRuleMode::from_int(domain_rule_mode),
            domain_rules: parse_domain_rules(domain_rules_raw),
            enable_logs,
        }
    }

    pub fn should_bypass(&self, host: Option<&str>) -> bool {
        let Some(raw) = host else {
            return self.domain_rule_mode == DomainRuleMode::AllExceptExcluded;
        };
        let normalized = normalize_host(raw);
        if normalized.is_empty() || is_ip_literal(&normalized) {
            return self.domain_rule_mode == DomainRuleMode::AllExceptExcluded;
        }
        let matched = self.domain_rules.iter().any(|rule| {
            normalized == *rule
                || (normalized.len() > rule.len()
                    && normalized.ends_with(rule.as_str())
                    && normalized.as_bytes()[normalized.len() - rule.len() - 1] == b'.')
        });
        match self.domain_rule_mode {
            DomainRuleMode::AllExceptExcluded => !matched,
            DomainRuleMode::OnlyIncluded => matched,
        }
    }
}

pub fn normalize_host(host: &str) -> String {
    let stripped = strip_brackets(host.trim());
    stripped.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn strip_brackets(value: &str) -> &str {
    if value.starts_with('[') && value.ends_with(']') && value.len() >= 2 {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

pub fn is_ip_literal(host: &str) -> bool {
    let clean = strip_brackets(host.trim()).trim();
    if clean.is_empty() {
        return false;
    }
    let without_zone = clean.split('%').next().unwrap_or("");
    if without_zone.contains(':') {
        Ipv6Addr::from_str(without_zone).is_ok()
    } else {
        Ipv4Addr::from_str(without_zone).is_ok()
    }
}

pub fn parse_domain_rules(raw: &str) -> Vec<String> {
    let mut rules = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut value = trimmed.to_ascii_lowercase();
        if let Some(rest) = value.strip_prefix("*.") {
            value = rest.to_string();
        }
        let value = value.trim().trim_end_matches('.');
        if value.is_empty() || is_ip_literal(value) {
            continue;
        }
        if !rules.iter().any(|existing: &String| existing == value) {
            rules.push(value.to_string());
        }
    }
    rules
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub record_version_major: u8,
    pub record_version_minor: u8,
    pub record_payload_start: usize,
    pub record_payload_length: usize,
    pub sni_host_name: String,
    pub sni_offset: usize,
    pub sni_length: usize,
    pub split_index: usize,
}

impl TlsClientHelloInfo {
    pub fn record_total_length(&self) -> usize {
        self.record_payload_start + self.record_payload_length
    }
}

pub fn peek_tls_record_total_len(data: &[u8]) -> Option<usize> {
    if data.len() < TLS_RECORD_HEADER_SIZE {
        return None;
    }
    let content_type = data[0];
    let major = data[1];
    let minor = data[2];
    if content_type != CONTENT_TYPE_HANDSHAKE || major != 0x03 || minor > 0x04 {
        return None;
    }
    let payload_len = read_u16(data, 3) as usize;
    if payload_len == 0 || payload_len > MAX_TLS_RECORD_PAYLOAD {
        return None;
    }
    Some(TLS_RECORD_HEADER_SIZE + payload_len)
}

pub fn is_client_hello_record(data: &[u8]) -> bool {
    let Some(total) = peek_tls_record_total_len(data) else {
        return false;
    };
    data.len() >= 6 && total >= 6 && data[5] == HANDSHAKE_TYPE_CLIENT_HELLO
}

pub fn parse_tls_client_hello(data: &[u8]) -> Option<TlsClientHelloInfo> {
    if data.len() < TLS_RECORD_HEADER_SIZE + 4 {
        return None;
    }
    let content_type = data[0];
    let record_major = data[1];
    let record_minor = data[2];
    if content_type != CONTENT_TYPE_HANDSHAKE || record_major != 0x03 || record_minor > 0x04 {
        return None;
    }

    let record_payload_len = read_u16(data, 3) as usize;
    if !(4..=MAX_TLS_RECORD_PAYLOAD).contains(&record_payload_len) {
        return None;
    }
    let record_end = TLS_RECORD_HEADER_SIZE + record_payload_len;
    if data.len() < record_end {
        return None;
    }

    let mut pos = TLS_RECORD_HEADER_SIZE;
    if data[pos] != HANDSHAKE_TYPE_CLIENT_HELLO {
        return None;
    }
    pos += 1;

    let handshake_len = read_u24(data, pos) as usize;
    pos += 3;
    let handshake_end = pos.checked_add(handshake_len)?;
    if handshake_len < 38 || handshake_end > record_end {
        return None;
    }

    // Legacy client_version (TLS 1.0 - 1.3 uses 0x03, 0x00..=0x04)
    let client_major = data[pos];
    let client_minor = data[pos + 1];
    if client_major != 0x03 || client_minor > 0x04 {
        return None;
    }
    pos += 2 + 32; // version + random
    if pos >= handshake_end {
        return None;
    }

    // Session ID
    let session_id_len = data[pos] as usize;
    pos = pos.checked_add(1 + session_id_len)?;
    if pos + 2 > handshake_end {
        return None;
    }

    // Cipher suites
    let cipher_suites_len = read_u16(data, pos) as usize;
    pos = pos.checked_add(2 + cipher_suites_len)?;
    if pos + 1 > handshake_end {
        return None;
    }

    // Compression methods
    let compression_len = data[pos] as usize;
    pos = pos.checked_add(1 + compression_len)?;
    if pos + 2 > handshake_end {
        return None;
    }

    // Extensions
    let extensions_len = read_u16(data, pos) as usize;
    pos += 2;
    let extensions_end = pos.checked_add(extensions_len)?;
    if extensions_end > handshake_end {
        return None;
    }

    while pos + 4 <= extensions_end {
        let ext_type = read_u16(data, pos);
        let ext_len = read_u16(data, pos + 2) as usize;
        pos += 4;
        let ext_end = pos.checked_add(ext_len)?;
        if ext_end > extensions_end {
            return None;
        }

        if ext_type == EXTENSION_TYPE_SERVER_NAME {
            if ext_len < 2 {
                return None;
            }
            let list_len = read_u16(data, pos) as usize;
            let mut sni_pos = pos + 2;
            let list_end = sni_pos.checked_add(list_len)?;
            if list_end > ext_end {
                return None;
            }

            while sni_pos + 3 <= list_end {
                let name_type = data[sni_pos];
                let name_len = read_u16(data, sni_pos + 1) as usize;
                sni_pos += 3;
                let name_end = sni_pos.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }

                if name_type == SNI_NAME_TYPE_HOST_NAME && name_len > 0 {
                    let sni_host_name = String::from_utf8_lossy(&data[sni_pos..name_end]).into_owned();
                    let split_index = sni_pos + (name_len / 2).max(1);
                    return Some(TlsClientHelloInfo {
                        record_version_major: record_major,
                        record_version_minor: record_minor,
                        record_payload_start: TLS_RECORD_HEADER_SIZE,
                        record_payload_length: record_payload_len,
                        sni_host_name,
                        sni_offset: sni_pos,
                        sni_length: name_len,
                        split_index,
                    });
                }
                sni_pos = name_end;
            }
            return None;
        }
        pos = ext_end;
    }

    None
}

/// Splits a TLS ClientHello record into two valid RFC-compliant handshake records
/// inside the SNI hostname, preserving any trailing bytes after the record.
pub fn split_tls_record(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let info = parse_tls_client_hello(data)?;
    let payload_start = info.record_payload_start;
    let payload_end = info.record_total_length();
    let split_idx = info.split_index;
    if split_idx <= payload_start || split_idx >= payload_end {
        return None;
    }

    let part1_len = split_idx - payload_start;
    let part2_len = payload_end - split_idx;
    if part1_len == 0 || part2_len == 0 {
        return None;
    }

    let mut rec1 = Vec::with_capacity(TLS_RECORD_HEADER_SIZE + part1_len);
    rec1.push(CONTENT_TYPE_HANDSHAKE);
    rec1.push(info.record_version_major);
    rec1.push(info.record_version_minor);
    rec1.push(((part1_len >> 8) & 0xFF) as u8);
    rec1.push((part1_len & 0xFF) as u8);
    rec1.extend_from_slice(&data[payload_start..split_idx]);

    let mut rec2 = Vec::with_capacity(TLS_RECORD_HEADER_SIZE + part2_len);
    rec2.push(CONTENT_TYPE_HANDSHAKE);
    rec2.push(info.record_version_major);
    rec2.push(info.record_version_minor);
    rec2.push(((part2_len >> 8) & 0xFF) as u8);
    rec2.push((part2_len & 0xFF) as u8);
    rec2.extend_from_slice(&data[split_idx..payload_end]);

    if data.len() > payload_end {
        Some(vec![rec1, rec2, data[payload_end..].to_vec()])
    } else {
        Some(vec![rec1, rec2])
    }
}

pub async fn write_client_hello_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    bypass_mode: BypassMode,
    tcp_chunk_size: usize,
    chunk_delay_ms: u64,
) -> io::Result<bool> {
    if data.is_empty() {
        return Ok(false);
    }
    let chunk_size = tcp_chunk_size.clamp(1, 64);
    let delay = Duration::from_millis(chunk_delay_ms.min(100));

    match bypass_mode {
        BypassMode::None => {
            writer.write_all(data).await?;
            writer.flush().await?;
            Ok(false)
        }
        BypassMode::TlsRecordSplit => {
            if let Some(records) = split_tls_record(data) {
                for rec in records {
                    writer.write_all(&rec).await?;
                    writer.flush().await?;
                }
                Ok(true)
            } else {
                writer.write_all(data).await?;
                writer.flush().await?;
                Ok(false)
            }
        }
        BypassMode::TcpChunkSplit => {
            if is_client_hello_record(data) {
                write_chunked_async(writer, data, chunk_size, delay).await?;
                Ok(true)
            } else {
                writer.write_all(data).await?;
                writer.flush().await?;
                Ok(false)
            }
        }
        BypassMode::TlsRecordAndTcpSplit => {
            if let Some(records) = split_tls_record(data) {
                for rec in records {
                    write_chunked_async(writer, &rec, chunk_size, delay).await?;
                }
                Ok(true)
            } else if is_client_hello_record(data) {
                write_chunked_async(writer, data, chunk_size, delay).await?;
                Ok(true)
            } else {
                writer.write_all(data).await?;
                writer.flush().await?;
                Ok(false)
            }
        }
    }
}

async fn write_chunked_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    chunk_size: usize,
    delay: Duration,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < data.len() {
        let end = (offset + chunk_size).min(data.len());
        writer.write_all(&data[offset..end]).await?;
        writer.flush().await?;
        offset = end;
        if offset < data.len() && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
    Ok(())
}

pub fn looks_like_http_request(data: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    METHODS.iter().any(|m| data.starts_with(m))
}

pub fn extract_http_host(data: &[u8]) -> Option<String> {
    let header_end = find_header_end(data);
    let mut line_start = find_next_line_start(data, 0, header_end)?;
    while line_start < header_end {
        let line_end = data[line_start..header_end]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| line_start + p)
            .unwrap_or(header_end);
        if matches_host_header(data, line_start, line_end) {
            let value = &data[line_start + 5..line_end];
            let trimmed = String::from_utf8_lossy(value).trim().to_string();
            if trimmed.is_empty() {
                return None;
            }
            let host = if trimmed.starts_with('[') {
                trimmed
                    .find(']')
                    .map(|idx| trimmed[1..idx].to_string())
                    .unwrap_or(trimmed)
            } else {
                trimmed
                    .rsplit_once(':')
                    .map(|(h, port)| {
                        if port.chars().all(|c| c.is_ascii_digit()) {
                            h.to_string()
                        } else {
                            trimmed.clone()
                        }
                    })
                    .unwrap_or(trimmed)
            };
            return if host.is_empty() { None } else { Some(host) };
        }
        line_start = find_next_line_start(data, line_start, header_end)?;
    }
    None
}

/// Rewrites plain HTTP `Host:` header name to `hOsT:` without modifying request line,
/// header values, other headers, or body.
pub fn obfuscate_http_host_header(data: &[u8]) -> (Vec<u8>, bool) {
    let mut out = data.to_vec();
    let header_end = find_header_end(&out);
    let mut modified = false;

    if let Some(mut line_start) = find_next_line_start(&out, 0, header_end) {
        while line_start < header_end {
            if matches_host_header(&out, line_start, header_end) {
                out[line_start..line_start + 4].copy_from_slice(HOST_OBFUSCATED);
                modified = true;
                break;
            }
            match find_next_line_start(&out, line_start, header_end) {
                Some(next) => line_start = next,
                None => break,
            }
        }
    }
    (out, modified)
}

fn find_header_end(data: &[u8]) -> usize {
    if data.len() >= 4 {
        for i in 0..=data.len() - 4 {
            if &data[i..i + 4] == b"\r\n\r\n" {
                return i + 2;
            }
        }
    }
    if data.len() >= 2 {
        for i in 0..=data.len() - 2 {
            if &data[i..i + 2] == b"\n\n" {
                return i + 1;
            }
        }
    }
    data.len()
}

fn find_next_line_start(data: &[u8], from: usize, limit: usize) -> Option<usize> {
    if from >= limit {
        return None;
    }
    for (idx, &b) in data[from..limit].iter().enumerate() {
        if b == b'\n' {
            return Some(from + idx + 1);
        }
    }
    None
}

fn matches_host_header(data: &[u8], pos: usize, limit: usize) -> bool {
    if pos + 5 > limit {
        return false;
    }
    (data[pos] | 0x20) == b'h'
        && (data[pos + 1] | 0x20) == b'o'
        && (data[pos + 2] | 0x20) == b's'
        && (data[pos + 3] | 0x20) == b't'
        && data[pos + 4] == b':'
}

fn read_u16(data: &[u8], offset: usize) -> u16 {
    ((data[offset] as u16) << 8) | (data[offset + 1] as u16)
}

fn read_u24(data: &[u8], offset: usize) -> u32 {
    ((data[offset] as u32) << 16) | ((data[offset + 1] as u32) << 8) | (data[offset + 2] as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(hostname: &str) -> Vec<u8> {
        let host_bytes = hostname.as_bytes();
        let mut sni_list = Vec::new();
        sni_list.push(0x00); // host_name
        sni_list.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(host_bytes);

        let mut sni_ext_data = Vec::new();
        sni_ext_data.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(&sni_list);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression len
        body.push(0x00); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let hlen = body.len() as u32;
        handshake.push(((hlen >> 16) & 0xFF) as u8);
        handshake.push(((hlen >> 8) & 0xFF) as u8);
        handshake.push((hlen & 0xFF) as u8);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn tls_parse_and_split_preserves_exact_payload() {
        let mut ch = build_client_hello("example.com");
        let orig_payload = ch[5..].to_vec();
        ch.extend_from_slice(b"TRAIL");

        let info = parse_tls_client_hello(&ch).expect("should parse ClientHello");
        assert_eq!(info.sni_host_name, "example.com");
        assert_eq!(info.split_index, info.sni_offset + 5);

        let parts = split_tls_record(&ch).expect("should split record");
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0][0], 0x16);
        assert_eq!(parts[1][0], 0x16);

        let mut combined = Vec::new();
        combined.extend_from_slice(&parts[0][5..]);
        combined.extend_from_slice(&parts[1][5..]);
        assert_eq!(combined, orig_payload);
        assert_eq!(parts[2], b"TRAIL");

        assert!(parse_tls_client_hello(b"GET / HTTP/1.1\r\n").is_none());
        assert!(parse_tls_client_hello(&ch[..12]).is_none());
    }

    #[test]
    fn http_host_extract_and_obfuscate() {
        let req = b"GET /test HTTP/1.1\r\nHost: Example.COM:8080\r\nX-Note: Host: stay\r\n\r\nHost: body";
        assert!(looks_like_http_request(req));
        assert_eq!(extract_http_host(req).as_deref(), Some("Example.COM"));

        let (out, modified) = obfuscate_http_host_header(req);
        assert!(modified);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\r\nhOsT: Example.COM:8080\r\n"));
        assert!(text.contains("X-Note: Host: stay"));
        assert!(text.ends_with("Host: body"));
    }

    #[test]
    fn domain_rules_match_kotlin_semantics() {
        let raw = "# comment\n*.example.com\n1.2.3.4\n::1\n";
        let exclude = TunnelConfig::from_raw(0, 2, 0, true, true, 0, raw, true);
        assert!(!exclude.should_bypass(Some("example.com")));
        assert!(!exclude.should_bypass(Some("sub.example.com.")));
        assert!(exclude.should_bypass(Some("notexample.com")));
        assert!(exclude.should_bypass(Some("1.2.3.4")));
        assert!(exclude.should_bypass(None));

        let include = TunnelConfig::from_raw(0, 2, 0, true, true, 1, raw, true);
        assert!(include.should_bypass(Some("EXAMPLE.com")));
        assert!(include.should_bypass(Some("a.b.example.com")));
        assert!(!include.should_bypass(Some("other.org")));
        assert!(!include.should_bypass(Some("8.8.8.8")));
        assert!(!include.should_bypass(None));
    }

    #[tokio::test]
    async fn async_write_client_hello_splits_and_chunks() {
        let ch = build_client_hello("blocked.example.org");
        let mut out = Vec::new();
        let did_split = write_client_hello_async(
            &mut out,
            &ch,
            BypassMode::TlsRecordAndTcpSplit,
            3,
            0,
        )
        .await
        .expect("write should succeed");
        assert!(did_split);
        let r1_len = read_u16(&out, 3) as usize;
        let r2_off = 5 + r1_len;
        let r2_len = read_u16(&out, r2_off + 3) as usize;
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&out[5..r2_off]);
        reassembled.extend_from_slice(&out[r2_off + 5..r2_off + 5 + r2_len]);
        assert_eq!(reassembled, &ch[5..]);
    }
}
