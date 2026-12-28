pub mod anthropic;
pub mod gemini;
pub mod openai;

use crate::config::Protocol;
use crate::metrics::MetricsInFlightGuard;
use crate::store::InFlightGuard;
use bytes::Bytes;
use futures_util::Stream;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Default)]
pub struct NormalizedUsage {
    pub model: Option<String>,
    pub usage_reported: bool,
    pub input_total: u64,
    pub input_uncached: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cache_write_5m: Option<u64>,
    pub cache_write_1h: Option<u64>,
    pub output_total: u64,
    pub output_thinking: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ParsedStreamResult {
    pub usage: NormalizedUsage,
    pub t_first_token: Option<Instant>,
    pub t_first_visible: Option<Instant>,
}

pub struct StreamChunk {
    pub at: Instant,
    pub data: Bytes,
}

pub struct StreamEndSignal {
    pub clean_finish: AtomicBool,
    pub dropped_chunks: AtomicBool,
    pub ended_at: Mutex<Option<Instant>>,
}

impl StreamEndSignal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            clean_finish: AtomicBool::new(false),
            dropped_chunks: AtomicBool::new(false),
            ended_at: Mutex::new(None),
        })
    }

    pub fn mark_end(&self, clean: bool) {
        if clean {
            self.clean_finish.store(true, Ordering::SeqCst);
        }
        let mut guard = self.ended_at.lock().expect("ended_at mutex");
        if guard.is_none() {
            *guard = Some(Instant::now());
        }
    }
}

/// Zero-buffering tee stream: forwards every chunk immediately to the client while sending
/// an O(1) ref-counted clone to a background usage/timing parser.
pub struct TapStream<S> {
    inner: Pin<Box<S>>,
    tx: Option<mpsc::Sender<StreamChunk>>,
    end_signal: Arc<StreamEndSignal>,
    _guard: InFlightGuard,
    _metrics_guard: MetricsInFlightGuard,
    completed: bool,
}

impl<S> TapStream<S> {
    pub fn new(
        inner: S,
        tx: mpsc::Sender<StreamChunk>,
        end_signal: Arc<StreamEndSignal>,
        guard: InFlightGuard,
        metrics_guard: MetricsInFlightGuard,
    ) -> Self {
        Self {
            inner: Box::pin(inner),
            tx: Some(tx),
            end_signal,
            _guard: guard,
            _metrics_guard: metrics_guard,
            completed: false,
        }
    }
}

impl<S, E> Stream for TapStream<S>
where
    S: Stream<Item = Result<Bytes, E>>,
{
    type Item = Result<Bytes, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                if let Some(tx) = &self.tx {
                    let msg = StreamChunk {
                        at: Instant::now(),
                        data: chunk.clone(),
                    };
                    if tx.try_send(msg).is_err() {
                        self.end_signal.dropped_chunks.store(true, Ordering::Relaxed);
                    }
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.completed = true;
                self.end_signal.mark_end(false);
                self.tx.take();
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.completed = true;
                self.end_signal.mark_end(true);
                self.tx.take();
                Poll::Ready(None)
            }
        }
    }
}

impl<S> Drop for TapStream<S> {
    fn drop(&mut self) {
        if !self.completed {
            self.end_signal.mark_end(false);
            self.tx.take();
        }
    }
}

/// Incremental UTF-8 line splitter for SSE chunks split across arbitrary TCP boundaries.
#[derive(Default)]
pub struct SseLineBuffer {
    buf: Vec<u8>,
}

impl SseLineBuffer {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(chunk);
        let mut lines = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            while matches!(line_bytes.last(), Some(b'\n' | b'\r')) {
                line_bytes.pop();
            }
            lines.push(String::from_utf8_lossy(&line_bytes).into_owned());
        }
        lines
    }

    pub fn finish(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        let mut rem = std::mem::take(&mut self.buf);
        while matches!(rem.last(), Some(b'\n' | b'\r')) {
            rem.pop();
        }
        if rem.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(&rem).into_owned())
        }
    }
}

/// Incremental top-level JSON object extractor for streaming JSON arrays (`[{...}, {...}]`)
/// such as Gemini's `streamGenerateContent` without `?alt=sse`.
#[derive(Default)]
pub struct JsonObjectStreamExtractor {
    buf: Vec<u8>,
    in_string: bool,
    escaped: bool,
    depth: usize,
    obj_start: Option<usize>,
}

impl JsonObjectStreamExtractor {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let start_scan = self.buf.len();
        self.buf.extend_from_slice(chunk);
        let mut objects = Vec::new();
        let mut last_consumed = 0usize;

        for i in start_scan..self.buf.len() {
            let b = self.buf[i];
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if b == b'"' {
                    self.in_string = false;
                }
                continue;
            }

            match b {
                b'"' => self.in_string = true,
                b'{' => {
                    if self.depth == 0 {
                        self.obj_start = Some(i);
                    }
                    self.depth += 1;
                }
                b'}' if self.depth > 0 => {
                    self.depth -= 1;
                    if self.depth == 0 {
                        if let Some(s) = self.obj_start.take() {
                            objects.push(self.buf[s..=i].to_vec());
                            last_consumed = i + 1;
                        }
                    }
                }
                _ => {}
            }
        }

        if last_consumed > 0 && self.depth == 0 {
            self.buf.drain(..last_consumed);
            self.obj_start = None;
        }
        objects
    }
}

pub enum ProtocolTapper {
    Anthropic(anthropic::AnthropicTapper),
    Gemini(gemini::GeminiTapper),
    OpenAi(openai::OpenAiTapper),
}

impl ProtocolTapper {
    pub fn new(protocol: Protocol, is_sse: bool) -> Self {
        match protocol {
            Protocol::Anthropic => Self::Anthropic(anthropic::AnthropicTapper::new(is_sse)),
            Protocol::Gemini => Self::Gemini(gemini::GeminiTapper::new(is_sse)),
            Protocol::OpenAi => Self::OpenAi(openai::OpenAiTapper::new(is_sse)),
        }
    }

    pub fn on_chunk(&mut self, at: Instant, chunk: &[u8]) {
        match self {
            Self::Anthropic(t) => t.on_chunk(at, chunk),
            Self::Gemini(t) => t.on_chunk(at, chunk),
            Self::OpenAi(t) => t.on_chunk(at, chunk),
        }
    }

    pub fn finish(self) -> ParsedStreamResult {
        match self {
            Self::Anthropic(t) => t.finish(),
            Self::Gemini(t) => t.finish(),
            Self::OpenAi(t) => t.finish(),
        }
    }
}
