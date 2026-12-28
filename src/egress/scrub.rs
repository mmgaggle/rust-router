use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use futures_util::Stream;
use http::{HeaderMap, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

const REDACTED: &[u8] = b"[REDACTED]";

/// Builds secret byte patterns to redact from upstream responses: raw bytes, percent-encoded form,
/// and standard/URL-safe Base64 forms (for secrets >= 8 bytes to avoid false positives).
pub fn build_scrub_needles(secrets: &[SecretString]) -> Vec<Vec<u8>> {
    let mut needles: Vec<Vec<u8>> = Vec::new();
    let mut push_unique = |cand: Vec<u8>| {
        if cand.len() >= 4 && !needles.contains(&cand) {
            needles.push(cand);
        }
    };

    for s in secrets {
        let raw = s.expose_secret().as_bytes();
        if raw.is_empty() {
            continue;
        }
        push_unique(raw.to_vec());

        let url_enc: String = url::form_urlencoded::byte_serialize(raw).collect();
        if url_enc.as_bytes() != raw {
            push_unique(url_enc.into_bytes());
        }

        if raw.len() >= 8 {
            push_unique(STANDARD.encode(raw).into_bytes());
            push_unique(URL_SAFE_NO_PAD.encode(raw).into_bytes());
        }
    }

    // Match longest needles first so encoded forms containing shorter prefixes redact cleanly.
    needles.sort_by_key(|b| std::cmp::Reverse(b.len()));
    needles
}

/// Replaces all occurrences of any needle in `input` with `[REDACTED]`, returning `(output, count)`.
pub fn scrub_slice(input: &[u8], needles: &[Vec<u8>]) -> (Vec<u8>, usize) {
    if needles.is_empty() || input.is_empty() {
        return (input.to_vec(), 0);
    }

    let mut out = Vec::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0usize;

    while i < input.len() {
        let mut matched_len = None;
        for needle in needles {
            if !needle.is_empty()
                && i + needle.len() <= input.len()
                && &input[i..i + needle.len()] == needle.as_slice()
            {
                matched_len = Some(needle.len());
                break;
            }
        }
        if let Some(len) = matched_len {
            out.extend_from_slice(REDACTED);
            count += 1;
            i += len;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }

    (out, count)
}

/// Redacts any secret occurrences from upstream response header values in-place.
pub fn scrub_headers(headers: &mut HeaderMap, needles: &[Vec<u8>]) -> usize {
    if needles.is_empty() {
        return 0;
    }
    let mut total = 0usize;
    for val in headers.values_mut() {
        let raw = val.as_bytes();
        let (scrubbed, count) = scrub_slice(raw, needles);
        if count > 0 {
            total += count;
            if let Ok(clean_val) = HeaderValue::from_bytes(&scrubbed) {
                *val = clean_val;
            } else {
                *val = HeaderValue::from_static("[REDACTED]");
            }
        }
    }
    total
}

/// Streaming response redactor using a bounded sliding tail window of `max_needle_len - 1` bytes.
/// Catches secrets split across arbitrary TCP chunks in O(secret_len) memory without buffering
/// full responses (safe for large git clone packfiles).
pub struct ScrubStream<S> {
    inner: Pin<Box<S>>,
    needles: Vec<Vec<u8>>,
    overlap: usize,
    tail: Vec<u8>,
    finished: bool,
    scrubbed_count: Arc<AtomicUsize>,
    bytes_out: Arc<AtomicU64>,
}

impl<S> ScrubStream<S> {
    pub fn new(
        inner: S,
        needles: Vec<Vec<u8>>,
        scrubbed_count: Arc<AtomicUsize>,
        bytes_out: Arc<AtomicU64>,
    ) -> Self {
        let max_len = needles.iter().map(|n| n.len()).max().unwrap_or(0);
        Self {
            inner: Box::pin(inner),
            needles,
            overlap: max_len.saturating_sub(1),
            tail: Vec::new(),
            finished: false,
            scrubbed_count,
            bytes_out,
        }
    }
}

impl<S, E> Stream for ScrubStream<S>
where
    S: Stream<Item = Result<Bytes, E>>,
{
    type Item = Result<Bytes, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }

        loop {
            match self.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => {
                    self.finished = true;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    if self.needles.is_empty() {
                        self.bytes_out
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        return Poll::Ready(Some(Ok(chunk)));
                    }

                    let mut combined = Vec::with_capacity(self.tail.len() + chunk.len());
                    combined.extend_from_slice(&self.tail);
                    combined.extend_from_slice(&chunk);
                    self.tail.clear();

                    let (scrubbed, count) = scrub_slice(&combined, &self.needles);
                    if count > 0 {
                        self.scrubbed_count.fetch_add(count, Ordering::Relaxed);
                    }

                    if scrubbed.len() <= self.overlap {
                        self.tail = scrubbed;
                        continue;
                    }

                    let split_at = scrubbed.len() - self.overlap;
                    self.tail = scrubbed[split_at..].to_vec();
                    let emit = Bytes::from(scrubbed[..split_at].to_vec());
                    self.bytes_out
                        .fetch_add(emit.len() as u64, Ordering::Relaxed);
                    return Poll::Ready(Some(Ok(emit)));
                }
                Poll::Ready(None) => {
                    self.finished = true;
                    if self.tail.is_empty() {
                        return Poll::Ready(None);
                    }
                    let rem = std::mem::take(&mut self.tail);
                    let (scrubbed, count) = scrub_slice(&rem, &self.needles);
                    if count > 0 {
                        self.scrubbed_count.fetch_add(count, Ordering::Relaxed);
                    }
                    let emit = Bytes::from(scrubbed);
                    self.bytes_out
                        .fetch_add(emit.len() as u64, Ordering::Relaxed);
                    return Poll::Ready(Some(Ok(emit)));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[tokio::test]
    async fn scrubs_secret_split_across_chunk_boundaries() {
        let secret = SecretString::from("ghp_SUPERSECRETTOKEN123456".to_string());
        let needles = build_scrub_needles(&[secret]);
        let scrubbed_count = Arc::new(AtomicUsize::new(0));
        let bytes_out = Arc::new(AtomicU64::new(0));

        // Split the secret intentionally across 3 separate TCP chunks
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from_static(b"error echoing header: ghp_SUPER")),
            Ok(Bytes::from_static(b"SECRETTO")),
            Ok(Bytes::from_static(b"KEN123456 and tail ok")),
        ];
        let mut stream = ScrubStream::new(
            futures_util::stream::iter(chunks),
            needles,
            scrubbed_count.clone(),
            bytes_out.clone(),
        );

        let mut collected = Vec::new();
        while let Some(item) = stream.next().await {
            collected.extend_from_slice(&item.unwrap());
        }
        let text = String::from_utf8(collected).unwrap();
        assert_eq!(text, "error echoing header: [REDACTED] and tail ok");
        assert_eq!(scrubbed_count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn scrubs_base64_and_header_values() {
        let secret = SecretString::from("redmine_secret_key_9999".to_string());
        let needles = build_scrub_needles(&[secret]);
        let b64 = STANDARD.encode("redmine_secret_key_9999");

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-debug-echo",
            HeaderValue::from_str(&format!("raw=redmine_secret_key_9999 b64={}", b64)).unwrap(),
        );

        let n = scrub_headers(&mut headers, &needles);
        assert_eq!(n, 2);
        assert_eq!(
            headers.get("x-debug-echo").unwrap().to_str().unwrap(),
            "raw=[REDACTED] b64=[REDACTED]"
        );
    }
}
