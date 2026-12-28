use crate::tap::{NormalizedUsage, ParsedStreamResult, SseLineBuffer};
use serde_json::Value;
use std::time::Instant;

pub struct AnthropicTapper {
    is_sse: bool,
    sse_buf: SseLineBuffer,
    json_buf: Vec<u8>,
    usage: NormalizedUsage,
    t_first_token: Option<Instant>,
    t_first_visible: Option<Instant>,
}

impl AnthropicTapper {
    pub fn new(is_sse: bool) -> Self {
        Self {
            is_sse,
            sse_buf: SseLineBuffer::default(),
            json_buf: Vec::new(),
            usage: NormalizedUsage::default(),
            t_first_token: None,
            t_first_visible: None,
        }
    }

    pub fn on_chunk(&mut self, at: Instant, chunk: &[u8]) {
        if self.is_sse {
            for line in self.sse_buf.push(chunk) {
                self.process_sse_line(at, &line);
            }
        } else {
            self.json_buf.extend_from_slice(chunk);
        }
    }

    pub fn finish(mut self) -> ParsedStreamResult {
        if self.is_sse {
            if let Some(rem) = self.sse_buf.finish() {
                self.process_sse_line(Instant::now(), &rem);
            }
        } else if !self.json_buf.is_empty() {
            if let Ok(val) = serde_json::from_slice::<Value>(&self.json_buf) {
                self.parse_non_streaming(&val);
            }
        }

        // Anthropic's input_tokens is ONLY the uncached tail after the last cache breakpoint.
        self.usage.input_total = self
            .usage
            .input_uncached
            .saturating_add(self.usage.cache_read)
            .saturating_add(self.usage.cache_write);

        ParsedStreamResult {
            usage: self.usage,
            t_first_token: self.t_first_token,
            t_first_visible: self.t_first_visible,
        }
    }

    fn process_sse_line(&mut self, at: Instant, line: &str) {
        let Some(data) = line.strip_prefix("data:") else {
            return;
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(payload) else {
            return;
        };

        let event_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match event_type {
            "message_start" => {
                if let Some(msg) = val.get("message") {
                    if let Some(m) = msg.get("model").and_then(|v| v.as_str()) {
                        self.usage.model = Some(m.to_string());
                    }
                    if let Some(u) = msg.get("usage") {
                        self.apply_usage(u);
                    }
                }
            }
            "content_block_delta" => {
                if self.t_first_token.is_none() {
                    self.t_first_token = Some(at);
                }
                let delta_type = val
                    .get("delta")
                    .and_then(|d| d.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if self.t_first_visible.is_none()
                    && delta_type != "thinking_delta"
                    && delta_type != "signature_delta"
                {
                    self.t_first_visible = Some(at);
                }
            }
            "message_delta" => {
                if let Some(u) = val.get("usage") {
                    self.apply_usage(u);
                }
            }
            _ => {}
        }
    }

    fn parse_non_streaming(&mut self, val: &Value) {
        if let Some(m) = val.get("model").and_then(|v| v.as_str()) {
            self.usage.model = Some(m.to_string());
        }
        if let Some(u) = val.get("usage") {
            self.apply_usage(u);
        } else if let Some(toks) = val.get("input_tokens").and_then(|v| v.as_u64()) {
            // /v1/messages/count_tokens response
            self.usage.usage_reported = true;
            self.usage.input_uncached = toks;
        }
    }

    fn apply_usage(&mut self, u: &Value) {
        let mut saw_any = false;
        if let Some(v) = u.get("input_tokens").and_then(|v| v.as_u64()) {
            self.usage.input_uncached = v;
            saw_any = true;
        }
        if let Some(v) = u.get("cache_read_input_tokens").and_then(|v| v.as_u64()) {
            self.usage.cache_read = v;
            saw_any = true;
        }
        if let Some(v) = u.get("cache_creation_input_tokens").and_then(|v| v.as_u64()) {
            self.usage.cache_write = v;
            saw_any = true;
        }
        if let Some(cc) = u.get("cache_creation") {
            if let Some(v5) = cc
                .get("ephemeral_5m_input_tokens")
                .and_then(|v| v.as_u64())
            {
                self.usage.cache_write_5m = Some(v5);
                saw_any = true;
            }
            if let Some(v1) = cc
                .get("ephemeral_1h_input_tokens")
                .and_then(|v| v.as_u64())
            {
                self.usage.cache_write_1h = Some(v1);
                saw_any = true;
            }
        }
        if let Some(v) = u.get("output_tokens").and_then(|v| v.as_u64()) {
            self.usage.output_total = v;
            saw_any = true;
        }
        if saw_any {
            self.usage.usage_reported = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anthropic_sse_cache_and_thinking_timings() {
        let mut tapper = AnthropicTapper::new(true);
        let t0 = Instant::now();
        let sse = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-20250514\",\"usage\":{\"input_tokens\":1800,\"cache_creation_input_tokens\":2400,\"cache_read_input_tokens\":48200,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2400,\"ephemeral_1h_input_tokens\":0},\"output_tokens\":1}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":612}}\n\n",
        );

        // Feed in small split chunks to exercise line reassembly
        for piece in sse.as_bytes().chunks(37) {
            tapper.on_chunk(t0, piece);
        }

        let res = tapper.finish();
        assert!(res.usage.usage_reported);
        assert_eq!(res.usage.model.as_deref(), Some("claude-sonnet-4-20250514"));
        assert_eq!(res.usage.input_uncached, 1800);
        assert_eq!(res.usage.cache_read, 48200);
        assert_eq!(res.usage.cache_write, 2400);
        assert_eq!(res.usage.cache_write_5m, Some(2400));
        assert_eq!(res.usage.cache_write_1h, Some(0));
        assert_eq!(res.usage.input_total, 52400);
        assert_eq!(res.usage.output_total, 612);
        assert!(res.t_first_token.is_some());
        assert!(res.t_first_visible.is_some());
    }
}
