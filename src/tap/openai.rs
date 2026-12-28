use crate::tap::{NormalizedUsage, ParsedStreamResult, SseLineBuffer};
use serde_json::Value;
use std::time::Instant;

pub struct OpenAiTapper {
    is_sse: bool,
    sse_buf: SseLineBuffer,
    json_buf: Vec<u8>,
    usage: NormalizedUsage,
    t_first_token: Option<Instant>,
    t_first_visible: Option<Instant>,
}

impl OpenAiTapper {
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
        let Ok(val) = serde_json::from_str::<Value>(payload) else {
            return;
        };

        // 1. OpenAI Responses API events carry a top-level "type" field.
        if let Some(ev_type) = val.get("type").and_then(|v| v.as_str()) {
            match ev_type {
                "response.created" | "response.in_progress" => {
                    if let Some(m) = val
                        .get("response")
                        .and_then(|r| r.get("model"))
                        .and_then(|v| v.as_str())
                    {
                        self.usage.model = Some(m.to_string());
                    }
                }
                "response.reasoning_summary_text.delta"
                | "response.reasoning.delta"
                | "response.reasoning_text.delta" => {
                    if self.t_first_token.is_none() {
                        self.t_first_token = Some(at);
                    }
                }
                "response.output_text.delta" | "response.function_call_arguments.delta" => {
                    if self.t_first_token.is_none() {
                        self.t_first_token = Some(at);
                    }
                    if self.t_first_visible.is_none() {
                        self.t_first_visible = Some(at);
                    }
                }
                "response.completed" | "response.incomplete" => {
                    if let Some(resp) = val.get("response") {
                        if let Some(m) = resp.get("model").and_then(|v| v.as_str()) {
                            self.usage.model = Some(m.to_string());
                        }
                        if let Some(u) = resp.get("usage") {
                            self.apply_usage(u);
                        }
                    }
                }
                _ => {}
            }
            return;
        }

        // 2. OpenAI Chat Completions (and vLLM / SGLang / OpenRouter) chunks.
        if let Some(m) = val.get("model").and_then(|v| v.as_str()) {
            self.usage.model = Some(m.to_string());
        }

        if let Some(choices) = val.get("choices").and_then(|c| c.as_array()) {
            for choice in choices {
                if let Some(delta) = choice.get("delta") {
                    let has_reasoning = delta
                        .get("reasoning_content")
                        .or_else(|| delta.get("reasoning"))
                        .and_then(|v| v.as_str())
                        .map(|s| !s.is_empty())
                        .unwrap_or(false);
                    let has_visible = delta
                        .get("content")
                        .and_then(|v| v.as_str())
                        .map(|s| !s.is_empty())
                        .unwrap_or(false)
                        || delta
                            .get("tool_calls")
                            .and_then(|v| v.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);

                    if (has_reasoning || has_visible) && self.t_first_token.is_none() {
                        self.t_first_token = Some(at);
                    }
                    if has_visible && self.t_first_visible.is_none() {
                        self.t_first_visible = Some(at);
                    }
                }
            }
        }

        if let Some(u) = val.get("usage") {
            if u.is_object() {
                self.apply_usage(u);
            }
        }
    }

    fn parse_non_streaming(&mut self, val: &Value) {
        if let Some(m) = val.get("model").and_then(|v| v.as_str()) {
            self.usage.model = Some(m.to_string());
        }
        if let Some(u) = val.get("usage") {
            if u.is_object() {
                self.apply_usage(u);
            }
        }
    }

    fn apply_usage(&mut self, u: &Value) {
        // Supports both Chat Completions (`prompt_tokens`/`completion_tokens`)
        // and Responses API (`input_tokens`/`output_tokens`).
        let input = u
            .get("prompt_tokens")
            .or_else(|| u.get("input_tokens"))
            .and_then(|v| v.as_u64());
        let output = u
            .get("completion_tokens")
            .or_else(|| u.get("output_tokens"))
            .and_then(|v| v.as_u64());
        let cached = u
            .get("prompt_tokens_details")
            .or_else(|| u.get("input_tokens_details"))
            .and_then(|d| d.get("cached_tokens"))
            .and_then(|v| v.as_u64());
        let reasoning = u
            .get("completion_tokens_details")
            .or_else(|| u.get("output_tokens_details"))
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(|v| v.as_u64());

        if let Some(v) = input {
            self.usage.input_total = v;
            self.usage.usage_reported = true;
        }
        if let Some(v) = output {
            self.usage.output_total = v;
            self.usage.usage_reported = true;
        }
        if let Some(v) = cached {
            self.usage.cache_read = v;
        }
        if let Some(v) = reasoning {
            self.usage.output_thinking = Some(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openai_responses_api_sse() {
        let mut tapper = OpenAiTapper::new(true);
        let t0 = Instant::now();
        let sse = concat!(
            "data: {\"type\":\"response.created\",\"response\":{\"model\":\"gpt-5\"}}\n\n",
            "data: {\"type\":\"response.reasoning.delta\",\"delta\":\"step 1\"}\n\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"done\"}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":20000,\"input_tokens_details\":{\"cached_tokens\":16000},\"output_tokens\":500,\"output_tokens_details\":{\"reasoning_tokens\":200}}}}\n\n",
        );

        tapper.on_chunk(t0, sse.as_bytes());
        let res = tapper.finish();
        assert!(res.usage.usage_reported);
        assert_eq!(res.usage.model.as_deref(), Some("gpt-5"));
        assert_eq!(res.usage.input_total, 20000);
        assert_eq!(res.usage.cache_read, 16000);
        assert_eq!(res.usage.input_uncached, 4000);
        assert_eq!(res.usage.output_total, 500);
        assert_eq!(res.usage.output_thinking, Some(200));
        assert!(res.t_first_token.is_some());
        assert!(res.t_first_visible.is_some());
    }

    #[test]
    fn parses_openai_chat_completions_sse() {
        let mut tapper = OpenAiTapper::new(true);
        let t0 = Instant::now();
        let sse = concat!(
            "data: {\"model\":\"qwen3-coder\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
            "data: {\"model\":\"qwen3-coder\",\"choices\":[],\"usage\":{\"prompt_tokens\":4096,\"prompt_tokens_details\":{\"cached_tokens\":3072},\"completion_tokens\":128}}\n\n",
            "data: [DONE]\n\n",
        );
        tapper.on_chunk(t0, sse.as_bytes());
        let res = tapper.finish();
        assert!(res.usage.usage_reported);
        assert_eq!(res.usage.input_total, 4096);
        assert_eq!(res.usage.cache_read, 3072);
        assert_eq!(res.usage.input_uncached, 1024);
        assert_eq!(res.usage.output_total, 128);
    }
}
