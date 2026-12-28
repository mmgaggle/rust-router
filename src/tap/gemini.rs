use crate::tap::{JsonObjectStreamExtractor, NormalizedUsage, ParsedStreamResult, SseLineBuffer};
use serde_json::Value;
use std::time::Instant;

pub struct GeminiTapper {
    is_sse: bool,
    sse_buf: SseLineBuffer,
    json_extractor: JsonObjectStreamExtractor,
    usage: NormalizedUsage,
    t_first_token: Option<Instant>,
    t_first_visible: Option<Instant>,
}

impl GeminiTapper {
    pub fn new(is_sse: bool) -> Self {
        Self {
            is_sse,
            sse_buf: SseLineBuffer::default(),
            json_extractor: JsonObjectStreamExtractor::default(),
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
            for obj_bytes in self.json_extractor.push(chunk) {
                if let Ok(val) = serde_json::from_slice::<Value>(&obj_bytes) {
                    self.process_chunk_object(at, &val);
                }
            }
        }
    }

    pub fn finish(mut self) -> ParsedStreamResult {
        if self.is_sse {
            if let Some(rem) = self.sse_buf.finish() {
                self.process_sse_line(Instant::now(), &rem);
            }
        }

        // Gemini reports promptTokenCount as TOTAL input including cachedContentTokenCount.
        self.usage.input_uncached = self
            .usage
            .input_total
            .saturating_sub(self.usage.cache_read);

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
        if let Ok(val) = serde_json::from_str::<Value>(payload) {
            self.process_chunk_object(at, &val);
        }
    }

    fn process_chunk_object(&mut self, at: Instant, val: &Value) {
        if let Some(m) = val.get("modelVersion").and_then(|v| v.as_str()) {
            self.usage.model = Some(m.to_string());
        }

        if let Some(candidates) = val.get("candidates").and_then(|v| v.as_array()) {
            for cand in candidates {
                if let Some(parts) = cand
                    .get("content")
                    .and_then(|c| c.get("parts"))
                    .and_then(|p| p.as_array())
                {
                    for part in parts {
                        let has_payload = part
                            .get("text")
                            .and_then(|t| t.as_str())
                            .map(|s| !s.is_empty())
                            .unwrap_or(false)
                            || part.get("functionCall").is_some()
                            || part.get("inlineData").is_some();

                        if has_payload {
                            if self.t_first_token.is_none() {
                                self.t_first_token = Some(at);
                            }
                            let is_thought = part
                                .get("thought")
                                .and_then(|b| b.as_bool())
                                .unwrap_or(false);
                            if !is_thought && self.t_first_visible.is_none() {
                                self.t_first_visible = Some(at);
                            }
                        }
                    }
                }
            }
        }

        if let Some(meta) = val.get("usageMetadata") {
            let prompt = meta
                .get("promptTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(self.usage.input_total);
            let cached = meta
                .get("cachedContentTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(self.usage.cache_read);
            let candidates = meta
                .get("candidatesTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let thoughts = meta.get("thoughtsTokenCount").and_then(|v| v.as_u64());

            self.usage.input_total = prompt;
            self.usage.cache_read = cached;
            self.usage.output_thinking = thoughts.or(self.usage.output_thinking);
            self.usage.output_total = candidates.saturating_add(self.usage.output_thinking.unwrap_or(0));
            self.usage.usage_reported = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gemini_sse_and_json_array_streams() {
        let mut tapper = GeminiTapper::new(false);
        let t0 = Instant::now();
        let body = r#"[
            {"candidates":[{"content":{"parts":[{"text":"thinking...","thought":true}]}}],"modelVersion":"gemini-2.5-pro"},
            {"candidates":[{"content":{"parts":[{"text":"Answer!"}]}}],"usageMetadata":{"promptTokenCount":10000,"cachedContentTokenCount":8500,"candidatesTokenCount":120,"thoughtsTokenCount":300}}
        ]"#;

        for piece in body.as_bytes().chunks(29) {
            tapper.on_chunk(t0, piece);
        }

        let res = tapper.finish();
        assert!(res.usage.usage_reported);
        assert_eq!(res.usage.model.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(res.usage.input_total, 10000);
        assert_eq!(res.usage.cache_read, 8500);
        assert_eq!(res.usage.input_uncached, 1500);
        assert_eq!(res.usage.output_thinking, Some(300));
        assert_eq!(res.usage.output_total, 420);
        assert!(res.t_first_token.is_some());
        assert!(res.t_first_visible.is_some());
    }
}
