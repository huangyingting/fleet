//! Pure-Rust CPU inference for DeBERTa-v2/v3 text classifiers, used by the
//! WaFi Gateway for prompt-injection detection with
//! `protectai/deberta-v3-base-prompt-injection-v2`. No Python, PyTorch or
//! native runtime, and no third-party code for the model itself: the
//! tokenizer (`tokenizer`) reproduces Hugging Face's, linear layers use SIMD
//! kernels over pre-packed weights (`packed`), attention products register-
//! tiled kernels (`attention`), each picked for the CPU at hand (`cpu`).
//!
//! Texts longer than the model's window are scored in overlapping windows;
//! the text's score is the highest window score.

pub mod attention;
pub mod cpu;
pub mod model;
pub mod ops;
pub mod packed;
pub mod safetensors;
pub mod tokenizer;

use std::path::Path;

use anyhow::{Context, ensure};

pub use model::{Config, Model};
pub use packed::Precision;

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
    /// How encoder weights are stored: f32 and f16 multiply in f32 (the
    /// reference's verdicts); bf16 and int8, where the CPU has instructions
    /// for them, multiply in those types, faster but with verdicts that
    /// can differ near the threshold.
    pub precision: Precision,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            threads: std::thread::available_parallelism().map_or(2, |n| n.get().min(4)),
            window: 510,
            overlap: 64,
            max_windows: 8,
            precision: Precision::F32,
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
    tokenizer: tokenizer::Tokenizer,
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
            .thread_name(|i| format!("wafi-guard-{i}"))
            .build()?;
        let model = pool.install(|| Model::load(dir, options.precision))?;
        // One line on what runs, as operators cannot tell otherwise (a
        // precision the CPU has no instructions for falls back to f16).
        let requested = cpu::precision(options.precision);
        let held = model.precision();
        let fallback = if held == requested {
            String::new()
        } else {
            format!(" ({} not supported on this CPU)", requested.name())
        };
        // (The levels only: naming the attention tiles would measure them
        // all now rather than as texts first need them.)
        let choice = cpu::choice();
        let short = if choice.short == choice.isa {
            String::new()
        } else {
            format!(", {} for short texts", choice.short.name())
        };
        tracing::info!(
            "prompt-injection model: {} weights{fallback}; kernels {}{short} ({}); {}",
            held.name(),
            choice.isa.name(),
            choice.by,
            cpu::plan(held),
        );
        // tokenizer.json's truncation and padding settings are not applied:
        // windows are cut here, so text past the first window is scored too.
        let tokenizer = tokenizer::Tokenizer::from_file(&dir.join("tokenizer.json"))?;
        let id = |token: &str| {
            tokenizer
                .token_id(token)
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
        // Last, so a background measurement does not slow loading down.
        model.prepare();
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
        Ok(self.score_batch(&[text])?.pop().unwrap())
    }

    /// Score several texts together: their windows go through the model in
    /// as few batches as [`BATCH_TOKENS`] allows, which costs much less
    /// than scoring them one by one when they are short.
    pub fn score_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Score>> {
        let Options {
            window,
            overlap,
            max_windows,
            ..
        } = self.options;
        let step = window - overlap;
        let mut scores = Vec::with_capacity(texts.len());
        // (text, token ids with [CLS] and [SEP]) of every window.
        let mut windows: Vec<(usize, Vec<u32>)> = Vec::new();
        for (t, text) in texts.iter().enumerate() {
            let tokens = self.tokenizer.encode(text);
            let mut starts = vec![0usize];
            while starts.last().unwrap() + window < tokens.len() {
                starts.push(starts.last().unwrap() + step);
            }
            let truncated = starts.len() > max_windows;
            starts.truncate(max_windows);
            for &start in &starts {
                let mut ids = Vec::with_capacity(window + 2);
                ids.push(self.cls);
                ids.extend_from_slice(&tokens[start..(start + window).min(tokens.len())]);
                ids.push(self.sep);
                windows.push((t, ids));
            }
            scores.push(Score {
                probability: 0.0,
                tokens: tokens.len(),
                windows: starts.len(),
                truncated,
            });
        }
        let labels = self.model.config.labels.len();
        let mut at = 0;
        while at < windows.len() {
            // As many windows as fit the token budget (at least one).
            let mut end = at + 1;
            let mut tokens = windows[at].1.len();
            while end < windows.len() && tokens + windows[end].1.len() <= BATCH_TOKENS {
                tokens += windows[end].1.len();
                end += 1;
            }
            let batch: Vec<&[u32]> = windows[at..end]
                .iter()
                .map(|(_, ids)| ids.as_slice())
                .collect();
            let logits = self.pool.install(|| self.model.forward_batch(&batch))?;
            for ((t, _), mut logits) in windows[at..end].iter().zip(logits) {
                ops::softmax_rows(&mut logits, labels);
                let score = &mut scores[*t];
                score.probability = score.probability.max(logits[self.positive]);
            }
            at = end;
        }
        Ok(scores)
    }
}

/// Tokens per forward pass when scoring a batch: enough to share the
/// weights among many short texts, while bounding the memory one pass
/// needs.
pub const BATCH_TOKENS: usize = 2048;
