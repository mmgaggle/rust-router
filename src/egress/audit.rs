use anyhow::{Context, Result};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressAuditRecord {
    pub schema_version: u32,
    pub ts_start_us: i64,
    pub request_id: String,
    pub agent_id: String,
    pub peer_ip: String,
    pub rule_name: Option<String>,
    pub host: String,
    pub port: u16,
    pub mode: String,
    pub method: String,
    pub path: Option<String>,
    pub sanitized_query: Option<String>,
    pub decision: String,
    pub status: u16,
    pub injected_handles: Vec<String>,
    pub scrubbed_count: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_ms: f64,
}

struct ActiveAuditFile {
    date: NaiveDate,
    writer: BufWriter<File>,
}

pub struct EgressAuditWriter {
    dir: PathBuf,
    active: Mutex<Option<ActiveAuditFile>>,
}

impl EgressAuditWriter {
    pub fn open(dir: PathBuf) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create egress audit dir {}", dir.display()))?;
        Ok(Arc::new(Self {
            dir,
            active: Mutex::new(None),
        }))
    }

    pub async fn write_record(&self, rec: &EgressAuditRecord) -> Result<()> {
        let mut line =
            serde_json::to_string(rec).context("failed to serialize egress audit record")?;
        line.push('\n');

        let today = Utc::now().date_naive();
        let mut guard = self.active.lock().await;
        let needs_rotate = guard.as_ref().map(|a| a.date != today).unwrap_or(true);
        if needs_rotate {
            if let Some(mut old) = guard.take() {
                let _ = old.writer.flush().await;
            }
            let path = self.dir.join(format!("egress-audit-{}.jsonl", today));
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .await
                .with_context(|| format!("failed to open egress audit file {}", path.display()))?;
            *guard = Some(ActiveAuditFile {
                date: today,
                writer: BufWriter::new(file),
            });
        }

        let active = guard.as_mut().expect("active egress audit writer");
        active.writer.write_all(line.as_bytes()).await?;
        active.writer.flush().await?;
        Ok(())
    }
}
