//! Pure-Rust CPU inference for DeBERTa-v2/v3 text classifiers, used by the
//! Fleet gateway for prompt-injection detection with
//! `protectai/deberta-v3-base-prompt-injection-v2`. No Python, PyTorch or
//! native runtime: the tokenizer is `tokenizers` (pure Rust), linear layers
//! use SIMD kernels over pre-packed weights (`packed`), and attention
//! products use the `gemm` crate.
//!
//! Texts longer than the model's window are scored in overlapping windows;
//! the text's score is the highest window score.

pub mod model;
pub mod ops;
pub mod packed;

use std::path::Path;

use anyhow::{Context, ensure};

pub use model::{Config, Model};

/// Scoring options.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Worker threads for one classification.
    pub threads: usize,
    /// Tokens of text per window (special tokens not included; at most the
    /// model's maximum minus two).
    pub window: usize,
    /// Tokens shared by consecutive windows.
    pub overlap: usize,
    /// Windows scored at most; text beyond them is not scored.
    pub max_windows: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            threads: std::thread::available_parallelism().map_or(2, |n| n.get().min(4)),
            window: 510,
            overlap: 64,
            max_windows: 8,
        }
    }
}

/// The result for one text.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Score {
    /// Probability of the positive label, the highest over windows.
    pub probability: f32,
    pub tokens: usize,
    pub windows: usize,
    /// Whether text was left unscored (more than `max_windows` windows).
    pub truncated: bool,
}

pub struct Classifier {
    model: Model,
    tokenizer: tokenizers::Tokenizer,
    cls: u32,
    sep: u32,
    positive: usize,
    options: Options,
    pool: rayon::ThreadPool,
}

impl Classifier {
    /// Load a model directory (`config.json`, `tokenizer.json`,
    /// `model.safetensors`). `positive` names the label scored (e.g.
    /// "INJECTION").
    pub fn load(dir: &Path, positive: &str, options: Options) -> anyhow::Result<Self> {
        ensure!(options.threads >= 1, "threads must be at least 1");
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(options.threads)
            .thread_name(|i| format!("fleet-guard-{i}"))
            .build()?;
        let model = pool.install(|| Model::load(dir))?;
        let mut tokenizer = tokenizers::Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| anyhow::anyhow!("{}: {e}", dir.join("tokenizer.json").display()))?;
        // tokenizer.json may carry truncation (512) and padding settings;
        // windows are cut here instead, so text past the first window is
        // scored too.
        tokenizer
            .with_truncation(None)
            .map_err(|e| anyhow::anyhow!("tokenizer: {e}"))?;
        tokenizer.with_padding(None);
        let id = |token: &str| {
            tokenizer
                .token_to_id(token)
                .with_context(|| format!("tokenizer has no {token}"))
        };
        let (cls, sep) = (id("[CLS]")?, id("[SEP]")?);
        let positive = model
            .config
            .labels
            .iter()
            .position(|l| l.eq_ignore_ascii_case(positive))
            .with_context(|| {
                format!(
                    "the model has no label {positive} (labels: {:?})",
                    model.config.labels
                )
            })?;
        let max = model.config.max_positions - 2;
        ensure!(
            options.window >= 16 && options.window <= max,
            "window must be 16..={max}"
        );
        ensure!(
            options.overlap < options.window,
            "overlap must be smaller than the window"
        );
        ensure!(options.max_windows >= 1, "max_windows must be at least 1");
        Ok(Self {
            model,
            tokenizer,
            cls,
            sep,
            positive,
            options,
            pool,
        })
    }

    pub fn config(&self) -> &Config {
        &self.model.config
    }

    /// Probability of each label for exactly these token ids.
    pub fn probabilities(&self, ids: &[u32]) -> anyhow::Result<Vec<f32>> {
        let mut logits = self.pool.install(|| self.model.forward(ids))?;
        ops::softmax_rows(&mut logits, self.model.config.labels.len());
        Ok(logits)
    }

    /// Score a text (blocking; run it off the async runtime).
    pub fn score(&self, text: &str) -> anyhow::Result<Score> {
        let encoding = self
            .tokenizer
            .encode(text, false)
            .map_err(|e| anyhow::anyhow!("tokenizer: {e}"))?;
        let tokens = encoding.get_ids();
        let Options {
            window,
            overlap,
            max_windows,
            ..
        } = self.options;
        let step = window - overlap;
        let mut starts = vec![0usize];
        while starts.last().unwrap() + window < tokens.len() {
            starts.push(starts.last().unwrap() + step);
        }
        let truncated = starts.len() > max_windows;
        starts.truncate(max_windows);
        let mut best = 0.0f32;
        let mut ids = Vec::with_capacity(window + 2);
        for &start in &starts {
            ids.clear();
            ids.push(self.cls);
            ids.extend_from_slice(&tokens[start..(start + window).min(tokens.len())]);
            ids.push(self.sep);
            let p = self.probabilities(&ids)?[self.positive];
            best = best.max(p);
        }
        Ok(Score {
            probability: best,
            tokens: tokens.len(),
            windows: starts.len(),
            truncated,
        })
    }
}
