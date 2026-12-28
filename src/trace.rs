use anyhow::{Context, Result};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvTraceRecord {
    pub schema_version: u32,
    pub ts_start_us: i64,
    pub request_id: String,
    pub agent_id: String,
    pub upstream: String,
    pub protocol: String,
    pub endpoint: String,
    pub model: String,
    pub conversation_fp: Option<String>,
    pub turn_index: Option<u64>,
    pub status: u16,
    pub stream: bool,
    pub aborted: bool,
    pub usage_reported: bool,
    pub trace_complete: bool,
    pub timings: TraceTimings,
    pub tokens: TraceTokens,
    pub cost_usd: f64,
    pub cache_meta: TraceCacheMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceTimings {
    pub t_headers_ms: f64,
    pub t_first_token_ms: Option<f64>,
    pub t_first_visible_ms: Option<f64>,
    pub t_end_ms: f64,
    pub tpot_ms: Option<f64>,
    pub inter_turn_gap_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceTokens {
    pub input_total: u64,
    pub input_uncached: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cache_write_5m: Option<u64>,
    pub cache_write_1h: Option<u64>,
    pub output_total: u64,
    pub output_thinking: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceCacheMeta {
    pub hit_ratio: Option<f64>,
    pub explicit_breakpoints: u32,
    pub block_bytes: usize,
    pub block_ids: Vec<u32>,
}

struct ActiveFile {
    date: NaiveDate,
    writer: BufWriter<File>,
}

pub struct TraceWriter {
    dir: PathBuf,
    active: Mutex<Option<ActiveFile>>,
}

impl TraceWriter {
    pub fn open(dir: PathBuf) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create trace directory {}", dir.display()))?;
        Ok(Arc::new(Self {
            dir,
            active: Mutex::new(None),
        }))
    }

    pub async fn write_record(&self, record: &KvTraceRecord) -> Result<()> {
        let mut line = serde_json::to_string(record).context("failed to serialize trace record")?;
        line.push('\n');

        let today = Utc::now().date_naive();
        let mut guard = self.active.lock().await;

        let needs_rotate = guard.as_ref().map(|a| a.date != today).unwrap_or(true);
        if needs_rotate {
            if let Some(mut old) = guard.take() {
                let _ = old.writer.flush().await;
            }
            let path = self.dir.join(format!("kv-trace-{}.jsonl", today));
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .await
                .with_context(|| format!("failed to open trace file {}", path.display()))?;
            *guard = Some(ActiveFile {
                date: today,
                writer: BufWriter::new(file),
            });
        }

        let active = guard.as_mut().expect("active trace writer initialized");
        active.writer.write_all(line.as_bytes()).await?;
        active.writer.flush().await?;
        Ok(())
    }
}
