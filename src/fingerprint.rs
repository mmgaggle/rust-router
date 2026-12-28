use crate::config::Protocol;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct RequestAnalysis {
    pub model: Option<String>,
    pub stream: bool,
    pub explicit_breakpoints: u32,
    pub conversation_fp: Option<String>,
    pub block_hashes: Vec<u64>,
    pub block_bytes: usize,
}

/// Read-only analysis of raw request bytes.
/// Produces irreversible keyed blake3 rolling prefix hashes (`block_hashes`) and `conversation_fp`
/// without mutating or persisting any prompt text.
pub fn analyze_request(
    protocol: Protocol,
    rest_path: &str,
    raw_body: &[u8],
    salt: &[u8; 32],
    block_bytes: usize,
) -> RequestAnalysis {
    let parsed: Option<Value> = if raw_body.is_empty() {
        None
    } else {
        serde_json::from_slice(raw_body).ok()
    };

    let model = match protocol {
        Protocol::Gemini => extract_gemini_model_from_path(rest_path).or_else(|| {
            parsed
                .as_ref()
                .and_then(|v| v.get("model"))
                .and_then(|m| m.as_str())
                .map(ToString::to_string)
        }),
        Protocol::Anthropic | Protocol::OpenAi => parsed
            .as_ref()
            .and_then(|v| v.get("model"))
            .and_then(|m| m.as_str())
            .map(ToString::to_string),
    };

    let stream = match protocol {
        Protocol::Gemini => rest_path.contains("streamGenerateContent"),
        Protocol::Anthropic | Protocol::OpenAi => parsed
            .as_ref()
            .and_then(|v| v.get("stream"))
            .and_then(|s| s.as_bool())
            .unwrap_or(false),
    };

    let Some(val) = parsed.as_ref() else {
        return RequestAnalysis {
            model,
            stream,
            explicit_breakpoints: 0,
            conversation_fp: None,
            block_hashes: Vec::new(),
            block_bytes,
        };
    };

    let mut canonical_prefix = Vec::with_capacity(raw_body.len().min(65536));
    let mut conv_seed = Vec::with_capacity(4096);
    let explicit_breakpoints: u32;

    match protocol {
        Protocol::Anthropic => {
            explicit_breakpoints = count_key_occurrences(val, "cache_control");
            if let Some(sys) = val.get("system") {
                canonical_prefix.extend_from_slice(b"system:");
                write_canonical_json(sys, &mut canonical_prefix);
                canonical_prefix.push(0x1F);

                conv_seed.extend_from_slice(b"system:");
                write_canonical_json(sys, &mut conv_seed);
                conv_seed.push(0x1F);
            }
            if let Some(tools) = val.get("tools").and_then(|t| t.as_array()) {
                canonical_prefix.extend_from_slice(b"tools:");
                for tool in tools {
                    write_canonical_json(tool, &mut canonical_prefix);
                    canonical_prefix.push(0x1E);
                }
                canonical_prefix.push(0x1F);
            }
            if let Some(msgs) = val.get("messages").and_then(|m| m.as_array()) {
                canonical_prefix.extend_from_slice(b"messages:");
                for msg in msgs {
                    write_canonical_json(msg, &mut canonical_prefix);
                    canonical_prefix.push(0x1E);
                }
                if let Some(first_user) = msgs
                    .iter()
                    .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
                    .or_else(|| msgs.first())
                {
                    conv_seed.extend_from_slice(b"first:");
                    write_canonical_json(first_user, &mut conv_seed);
                }
            }
        }
        Protocol::Gemini => {
            explicit_breakpoints = u32::from(
                val.get("cachedContent")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false),
            );
            if let Some(sys) = val
                .get("systemInstruction")
                .or_else(|| val.get("system_instruction"))
            {
                canonical_prefix.extend_from_slice(b"system:");
                write_canonical_json(sys, &mut canonical_prefix);
                canonical_prefix.push(0x1F);

                conv_seed.extend_from_slice(b"system:");
                write_canonical_json(sys, &mut conv_seed);
                conv_seed.push(0x1F);
            }
            if let Some(tools) = val.get("tools").and_then(|t| t.as_array()) {
                canonical_prefix.extend_from_slice(b"tools:");
                for tool in tools {
                    write_canonical_json(tool, &mut canonical_prefix);
                    canonical_prefix.push(0x1E);
                }
                canonical_prefix.push(0x1F);
            }
            if let Some(contents) = val.get("contents").and_then(|c| c.as_array()) {
                canonical_prefix.extend_from_slice(b"contents:");
                for item in contents {
                    write_canonical_json(item, &mut canonical_prefix);
                    canonical_prefix.push(0x1E);
                }
                if let Some(first_user) = contents
                    .iter()
                    .find(|c| c.get("role").and_then(|r| r.as_str()) == Some("user"))
                    .or_else(|| contents.first())
                {
                    conv_seed.extend_from_slice(b"first:");
                    write_canonical_json(first_user, &mut conv_seed);
                }
            }
        }
        Protocol::OpenAi => {
            explicit_breakpoints = u32::from(
                val.get("prompt_cache_key")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false),
            );
            if let Some(instr) = val.get("instructions") {
                canonical_prefix.extend_from_slice(b"instructions:");
                write_canonical_json(instr, &mut canonical_prefix);
                canonical_prefix.push(0x1F);

                conv_seed.extend_from_slice(b"instructions:");
                write_canonical_json(instr, &mut conv_seed);
                conv_seed.push(0x1F);
            }
            if let Some(tools) = val.get("tools").and_then(|t| t.as_array()) {
                canonical_prefix.extend_from_slice(b"tools:");
                for tool in tools {
                    write_canonical_json(tool, &mut canonical_prefix);
                    canonical_prefix.push(0x1E);
                }
                canonical_prefix.push(0x1F);
            }
            if let Some(msgs) = val.get("messages").and_then(|m| m.as_array()) {
                canonical_prefix.extend_from_slice(b"messages:");
                for msg in msgs {
                    write_canonical_json(msg, &mut canonical_prefix);
                    canonical_prefix.push(0x1E);
                }
                for sys in msgs.iter().filter(|m| {
                    matches!(
                        m.get("role").and_then(|r| r.as_str()),
                        Some("system" | "developer")
                    )
                }) {
                    conv_seed.extend_from_slice(b"sys:");
                    write_canonical_json(sys, &mut conv_seed);
                    conv_seed.push(0x1E);
                }
                if let Some(first_user) = msgs
                    .iter()
                    .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
                    .or_else(|| msgs.first())
                {
                    conv_seed.extend_from_slice(b"first:");
                    write_canonical_json(first_user, &mut conv_seed);
                }
            } else if let Some(input) = val.get("input") {
                canonical_prefix.extend_from_slice(b"input:");
                if let Some(arr) = input.as_array() {
                    for item in arr {
                        write_canonical_json(item, &mut canonical_prefix);
                        canonical_prefix.push(0x1E);
                    }
                    if let Some(first_item) = arr.first() {
                        conv_seed.extend_from_slice(b"first:");
                        write_canonical_json(first_item, &mut conv_seed);
                    }
                } else {
                    write_canonical_json(input, &mut canonical_prefix);
                    conv_seed.extend_from_slice(b"first:");
                    write_canonical_json(input, &mut conv_seed);
                }
            }
        }
    }

    let conversation_fp = if conv_seed.is_empty() {
        None
    } else {
        let mut hasher = blake3::Hasher::new_keyed(salt);
        hasher.update(protocol.as_str().as_bytes());
        hasher.update(b":conv:");
        hasher.update(&conv_seed);
        let digest = hasher.finalize();
        Some(hex::encode(&digest.as_bytes()[..8]))
    };

    let block_hashes = compute_rolling_block_hashes(&canonical_prefix, salt, block_bytes);

    RequestAnalysis {
        model,
        stream,
        explicit_breakpoints,
        conversation_fp,
        block_hashes,
        block_bytes,
    }
}

pub fn extract_gemini_model_from_path(rest_path: &str) -> Option<String> {
    // Handles paths like "v1beta/models/gemini-2.5-pro:streamGenerateContent"
    // or "v1/models/gemini-4-hydrogen:generateContent".
    let after_models = rest_path.split("models/").nth(1)?;
    let model_part = after_models
        .split([':', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if model_part.is_empty() {
        None
    } else {
        Some(model_part.to_string())
    }
}

/// Computes chained keyed blake3 hashes over `block_bytes`-sized slices.
/// Each hash commits to all prior blocks so identical prefixes yield identical leading hashes.
pub fn compute_rolling_block_hashes(data: &[u8], salt: &[u8; 32], block_bytes: usize) -> Vec<u64> {
    if data.is_empty() || block_bytes == 0 {
        return Vec::new();
    }
    let mut prev = [0u8; 32];
    let mut out = Vec::with_capacity(data.len().div_ceil(block_bytes));

    for chunk in data.chunks(block_bytes) {
        let mut hasher = blake3::Hasher::new_keyed(salt);
        hasher.update(&prev);
        hasher.update(chunk);
        let digest = hasher.finalize();
        prev = *digest.as_bytes();
        let h64 = u64::from_le_bytes(prev[..8].try_into().expect("8 bytes"));
        out.push(h64);
    }
    out
}

fn count_key_occurrences(val: &Value, target: &str) -> u32 {
    match val {
        Value::Object(map) => {
            let mut count = u32::from(map.contains_key(target));
            for v in map.values() {
                count += count_key_occurrences(v, target);
            }
            count
        }
        Value::Array(arr) => arr.iter().map(|v| count_key_occurrences(v, target)).sum(),
        _ => 0,
    }
}

/// Deterministic canonical JSON serialization for read-only prefix hashing.
fn write_canonical_json(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            if let Ok(encoded) = serde_json::to_vec(s) {
                out.extend_from_slice(&encoded);
            }
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                if let Ok(encoded_k) = serde_json::to_vec(k) {
                    out.extend_from_slice(&encoded_k);
                }
                out.push(b':');
                write_canonical_json(&map[*k], out);
            }
            out.push(b'}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_prefix_hashes_share_leading_blocks_across_turns() {
        let salt = [7u8; 32];
        let turn1 = serde_json::json!({
            "model": "claude-sonnet-4-20250514",
            "stream": true,
            "system": "You are a helpful coding assistant. ".repeat(30),
            "messages": [
                {"role": "user", "content": "Hello, inspect the repo."}
            ]
        });
        let turn2 = serde_json::json!({
            "model": "claude-sonnet-4-20250514",
            "stream": true,
            "system": "You are a helpful coding assistant. ".repeat(30),
            "messages": [
                {"role": "user", "content": "Hello, inspect the repo."},
                {"role": "assistant", "content": "Sure, I see Cargo.toml, src/proxy.rs, src/vault.rs, src/tls.rs, and migrations/001_init.sql. ".repeat(4)},
                {"role": "user", "content": "Now write comprehensive unit and integration tests for all protocols and cache metrics."}
            ]
        });

        let a1 = analyze_request(
            Protocol::Anthropic,
            "v1/messages",
            &serde_json::to_vec(&turn1).unwrap(),
            &salt,
            256,
        );
        let a2 = analyze_request(
            Protocol::Anthropic,
            "v1/messages",
            &serde_json::to_vec(&turn2).unwrap(),
            &salt,
            256,
        );

        assert_eq!(a1.conversation_fp, a2.conversation_fp);
        assert!(a1.block_hashes.len() >= 4);
        assert!(a2.block_hashes.len() > a1.block_hashes.len());
        // Every full block from turn1 (all except the final partial tail block) must match turn2!
        let shared = a1.block_hashes.len() - 1;
        assert_eq!(&a1.block_hashes[..shared], &a2.block_hashes[..shared]);
    }

    #[test]
    fn extracts_gemini_model_name_from_path() {
        assert_eq!(
            extract_gemini_model_from_path("v1beta/models/gemini-2.5-pro:streamGenerateContent")
                .as_deref(),
            Some("gemini-2.5-pro")
        );
    }
}
