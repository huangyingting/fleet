//! DeBERTa-v2 (and v3) sequence classification: weights from
//! `model.safetensors`, a forward pass for one sequence on the CPU.
//!
//! The computation follows `transformers`' `DebertaV2ForSequenceClassification`
//! for the configuration DeBERTa-v3 classifiers use (relative attention with
//! log buckets, shared attention keys, c2p and p2c, no absolute positions,
//! no token types, layer-normed relative embeddings). Two things are
//! arranged differently for speed without changing the result:
//!
//! * the relative embeddings, and their projections through each layer's
//!   query and key weights, do not depend on the input: they are computed
//!   once at load time;
//! * only the relative positions a sequence actually uses are multiplied
//!   (a 20-token prompt needs 39, not 512).

use std::path::Path;

use crate::safetensors::Tensors;
use anyhow::{Context, bail, ensure};
use memmap2::Mmap;
use rayon::prelude::*;
use serde_json::Value;

use crate::ops;

thread_local! {
    /// Attention scores and positional terms, reused across heads and
    /// layers.
    static SCRATCH: std::cell::RefCell<Vec<f32>> = const { std::cell::RefCell::new(Vec::new()) };
}
use crate::packed::{Packed, Precision};

#[derive(Clone, Debug)]
pub struct Config {
    pub hidden: usize,
    pub heads: usize,
    pub layers: usize,
    pub intermediate: usize,
    pub eps: f32,
    /// Log-bucket count (`position_buckets`).
    pub buckets: i64,
    /// `max_relative_positions`, or `max_position_embeddings` when unset.
    pub max_relative: i64,
    pub max_positions: usize,
    pub labels: Vec<String>,
}

impl Config {
    pub fn from_json(json: &Value) -> anyhow::Result<Self> {
        let int = |key: &str| {
            json[key]
                .as_i64()
                .with_context(|| format!("config.json: {key} missing"))
        };
        let string = |key: &str| json[key].as_str().unwrap_or("");
        ensure!(
            string("model_type") == "deberta-v2",
            "only deberta-v2 models are supported"
        );
        ensure!(
            json["relative_attention"].as_bool() == Some(true),
            "relative_attention must be true"
        );
        ensure!(
            json["share_att_key"].as_bool() == Some(true),
            "share_att_key must be true"
        );
        ensure!(
            json["position_biased_input"].as_bool() == Some(false),
            "position_biased_input must be false"
        );
        ensure!(
            json["type_vocab_size"].as_i64().unwrap_or(0) == 0,
            "token types are not supported"
        );
        ensure!(
            json["conv_kernel_size"].as_i64().unwrap_or(0) == 0,
            "convolution layers are not supported"
        );
        ensure!(
            string("hidden_act") == "gelu" && string("pooler_hidden_act") == "gelu",
            "only gelu activations are supported"
        );
        ensure!(
            string("norm_rel_ebd").contains("layer_norm"),
            "norm_rel_ebd must include layer_norm"
        );
        let mut att: Vec<&str> = json["pos_att_type"]
            .as_array()
            .context("pos_att_type missing")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        att.sort_unstable();
        ensure!(att == ["c2p", "p2c"], "pos_att_type must be c2p and p2c");
        let hidden = int("hidden_size")? as usize;
        if let Some(e) = json["embedding_size"].as_i64() {
            ensure!(
                e as usize == hidden,
                "embedding_size must equal hidden_size"
            );
        }
        ensure!(
            int("pooler_hidden_size")? as usize == hidden,
            "pooler_hidden_size must equal hidden_size"
        );
        let heads = int("num_attention_heads")? as usize;
        ensure!(
            hidden.is_multiple_of(heads),
            "hidden_size must be a multiple of the head count"
        );
        let max_positions = int("max_position_embeddings")? as usize;
        let max_relative = match json["max_relative_positions"].as_i64().unwrap_or(-1) {
            v if v < 1 => max_positions as i64,
            v => v,
        };
        let buckets = json["position_buckets"].as_i64().unwrap_or(-1);
        ensure!(buckets > 0, "position_buckets must be set");
        let mut labels: Vec<(usize, String)> = json["id2label"]
            .as_object()
            .context("id2label missing")?
            .iter()
            .map(|(k, v)| {
                Ok((
                    k.parse::<usize>()?,
                    v.as_str().unwrap_or_default().to_string(),
                ))
            })
            .collect::<anyhow::Result<_>>()?;
        labels.sort();
        ensure!(
            labels.iter().enumerate().all(|(i, (k, _))| *k == i),
            "id2label must be 0..n"
        );
        Ok(Self {
            hidden,
            heads,
            layers: int("num_hidden_layers")? as usize,
            intermediate: int("intermediate_size")? as usize,
            eps: json["layer_norm_eps"].as_f64().unwrap_or(1e-7) as f32,
            buckets,
            max_relative,
            max_positions,
            labels: labels.into_iter().map(|(_, l)| l).collect(),
        })
    }

    /// Width of the relative embedding table on each side (`pos_ebd_size`).
    pub fn span(&self) -> usize {
        self.buckets as usize
    }
}

/// `make_log_bucket_position` for one relative distance, in f32 as PyTorch
/// computes it.
pub fn bucket(relative: i64, bucket_size: i64, max_position: i64) -> i64 {
    let mid = bucket_size / 2;
    let abs = if relative < mid && relative > -mid {
        mid - 1
    } else {
        relative.abs()
    };
    if abs <= mid {
        return relative;
    }
    let log_pos = ((abs as f32 / mid as f32).ln() / ((max_position - 1) as f32 / mid as f32).ln()
        * (mid - 1) as f32)
        .ceil()
        + mid as f32;
    (log_pos * relative.signum() as f32) as i64
}

struct Linear {
    weight: Packed,
    bias: Vec<f32>,
}

impl Linear {
    /// `x (rows × in) → (rows × out)`.
    fn forward(&self, x: &[f32], rows: usize, threads: usize) -> Vec<f32> {
        let mut out = Vec::with_capacity(rows * self.weight.outputs);
        for _ in 0..rows {
            out.extend_from_slice(&self.bias);
        }
        self.weight
            .matmul_add(&mut out, x, self.weight.inputs, rows, threads);
        out
    }
}

struct Norm {
    gamma: Vec<f32>,
    beta: Vec<f32>,
}

struct Layer {
    /// Query, key and value projections stacked: `3·hidden × hidden`.
    qkv: Linear,
    attn_out: Linear,
    attn_norm: Norm,
    intermediate: Linear,
    output: Linear,
    out_norm: Norm,
    /// Relative embeddings through this layer's query and key projections:
    /// `2·span × hidden` each.
    pos_query: Vec<f32>,
    pos_key: Vec<f32>,
}

pub struct Model {
    pub config: Config,
    file: Mmap,
    /// Byte offset of the word embeddings in `file` (read row by row).
    embeddings_at: usize,
    vocab: usize,
    embed_norm: Norm,
    layers: Vec<Layer>,
    pooler: Linear,
    classifier: Linear,
}

fn read_f32(bytes: &[u8]) -> Vec<f32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes(*c))
        .collect()
}

impl Model {
    /// Load `config.json` and `model.safetensors` from `dir`.
    /// Encoder weights are kept in `precision` (or the one
    /// `WAFI_GUARD_PRECISION` names, see [`crate::cpu::precision`]); the
    /// pooler, the classifier and the positional projections stay f32.
    pub fn load(dir: &Path, precision: Precision) -> anyhow::Result<Self> {
        let precision = crate::cpu::precision(precision);
        let config_text = std::fs::read_to_string(dir.join("config.json"))
            .with_context(|| format!("reading {}", dir.join("config.json").display()))?;
        let config = Config::from_json(&serde_json::from_str(&config_text)?)?;
        let path = dir.join("model.safetensors");
        let file =
            std::fs::File::open(&path).with_context(|| format!("opening {}", path.display()))?;
        // SAFETY: the file is read-only model data; it is not modified while mapped.
        let file = unsafe { Mmap::map(&file)? };
        let tensors = Tensors::parse(&file).context("model.safetensors")?;
        let h = config.hidden;

        let get = |name: &str, shape: &[usize]| -> anyhow::Result<Vec<f32>> {
            let t = tensors
                .tensor(name)
                .with_context(|| format!("tensor {name} missing"))?;
            ensure!(t.dtype == "F32", "{name}: only f32 weights are supported");
            ensure!(
                t.shape == shape,
                "{name}: shape {:?}, expected {shape:?}",
                t.shape
            );
            Ok(read_f32(t.data))
        };
        // (out × in weight, bias)
        let raw =
            |prefix: &str, inputs: usize, outputs: usize| -> anyhow::Result<(Vec<f32>, Vec<f32>)> {
                Ok((
                    get(&format!("{prefix}.weight"), &[outputs, inputs])?,
                    get(&format!("{prefix}.bias"), &[outputs])?,
                ))
            };
        let pack = |(weight, bias): (Vec<f32>, Vec<f32>), precision| Linear {
            weight: Packed::with_precision(
                &weight,
                bias.len(),
                weight.len() / bias.len(),
                precision,
            ),
            bias,
        };
        let linear = |prefix: &str, inputs: usize, outputs: usize, precision| {
            raw(prefix, inputs, outputs).map(|w| pack(w, precision))
        };
        let norm = |prefix: &str| -> anyhow::Result<Norm> {
            Ok(Norm {
                gamma: get(&format!("{prefix}.weight"), &[h])?,
                beta: get(&format!("{prefix}.bias"), &[h])?,
            })
        };

        let words = tensors
            .tensor("deberta.embeddings.word_embeddings.weight")
            .context("word embeddings missing")?;
        ensure!(words.dtype == "F32" && words.shape.len() == 2 && words.shape[1] == h);
        let vocab = words.shape[0];
        let embeddings_at = words.data.as_ptr() as usize - file.as_ptr() as usize;
        let embed_norm = norm("deberta.embeddings.LayerNorm")?;

        let span = config.span();
        let mut rel = get("deberta.encoder.rel_embeddings.weight", &[2 * span, h])?;
        let rel_norm = norm("deberta.encoder.LayerNorm")?;
        ops::layer_norm(&mut rel, &rel_norm.gamma, &rel_norm.beta, config.eps);

        let threads = rayon::current_num_threads();
        let mut layers = Vec::with_capacity(config.layers);
        for i in 0..config.layers {
            let p = format!("deberta.encoder.layer.{i}");
            let q = raw(&format!("{p}.attention.self.query_proj"), h, h)?;
            let k = raw(&format!("{p}.attention.self.key_proj"), h, h)?;
            let v = raw(&format!("{p}.attention.self.value_proj"), h, h)?;
            let pos_query = pack(q.clone(), Precision::F32).forward(&rel, 2 * span, threads);
            let pos_key = pack(k.clone(), Precision::F32).forward(&rel, 2 * span, threads);
            // Stacked along the outputs: each token's row of the product
            // holds its query, key and value.
            // int8 everywhere but the feed-forward output, whose inputs
            // (GELU outputs, with large outliers) lose too much in 8 bits:
            // there int8 changed verdicts, f16 does not.
            let prec = |name: &str| match (precision, name) {
                (Precision::Int8, "output") => Precision::F16,
                (p, _) => p,
            };
            let qkv = pack(
                ([q.0, k.0, v.0].concat(), [q.1, k.1, v.1].concat()),
                prec("qkv"),
            );
            layers.push(Layer {
                qkv,
                attn_out: linear(
                    &format!("{p}.attention.output.dense"),
                    h,
                    h,
                    prec("attn_out"),
                )?,
                attn_norm: norm(&format!("{p}.attention.output.LayerNorm"))?,
                intermediate: linear(
                    &format!("{p}.intermediate.dense"),
                    h,
                    config.intermediate,
                    prec("intermediate"),
                )?,
                output: linear(
                    &format!("{p}.output.dense"),
                    config.intermediate,
                    h,
                    prec("output"),
                )?,
                out_norm: norm(&format!("{p}.output.LayerNorm"))?,
                pos_query,
                pos_key,
            });
        }
        let labels = config.labels.len();
        let pooler = linear("pooler.dense", h, h, Precision::F32)?;
        let classifier = linear("classifier", h, labels, Precision::F32)?;
        drop(tensors);
        // Everything but the word embeddings is copied out; release the
        // file pages read while loading (embedding rows fault back in as
        // tokens need them).
        #[cfg(unix)]
        // SAFETY: the mapping is read-only and file-backed, so dropped
        // pages are re-read from the file on the next access.
        unsafe {
            let _ = file.unchecked_advise(memmap2::UncheckedAdvice::DontNeed);
        }
        Ok(Self {
            config,
            file,
            embeddings_at,
            vocab,
            embed_norm,
            layers,
            pooler,
            classifier,
        })
    }

    /// How the encoder's weights are held: the precision asked for, or f16
    /// where the CPU has no instructions for it (int8 keeps its
    /// feed-forward output layers in f16 either way).
    pub fn precision(&self) -> Precision {
        self.layers
            .first()
            .map_or(Precision::F32, |l| l.qkv.weight.precision())
    }

    /// Start measuring how the products of the precisions in use run (once
    /// each; in the background unless waited for, see
    /// [`crate::cpu::prepare`]).
    pub fn prepare(&self) {
        for linear in self
            .layers
            .iter()
            .flat_map(|l| [&l.qkv, &l.attn_out, &l.intermediate, &l.output])
        {
            crate::cpu::prepare(linear.weight.precision());
        }
    }

    fn embedding(&self, id: u32, out: &mut [f32]) -> anyhow::Result<()> {
        let id = id as usize;
        if id >= self.vocab {
            bail!("token id {id} outside the vocabulary");
        }
        let h = self.config.hidden;
        let at = self.embeddings_at + id * h * 4;
        for (dst, c) in out
            .iter_mut()
            .zip(self.file[at..at + h * 4].as_chunks::<4>().0)
        {
            *dst = f32::from_le_bytes(*c);
        }
        Ok(())
    }

    /// Logits for one sequence of token ids (special tokens included).
    pub fn forward(&self, ids: &[u32]) -> anyhow::Result<Vec<f32>> {
        Ok(self.forward_batch(&[ids])?.pop().unwrap())
    }

    /// Logits for several sequences at once. The linear layers run once
    /// over all sequences' rows, so every weight is read once per batch
    /// rather than once per sequence; attention runs per sequence.
    pub fn forward_batch(&self, batch: &[&[u32]]) -> anyhow::Result<Vec<Vec<f32>>> {
        let cfg = &self.config;
        let h = cfg.hidden;
        ensure!(!batch.is_empty(), "empty batch");
        for ids in batch {
            ensure!(
                !ids.is_empty() && ids.len() <= cfg.max_positions,
                "sequence length {} outside 1..={}",
                ids.len(),
                cfg.max_positions
            );
        }
        let threads = rayon::current_num_threads();
        let seqs: Vec<Sequence> = {
            let mut start = 0;
            batch
                .iter()
                .map(|ids| {
                    let seq = Sequence::new(cfg, start, ids.len());
                    start += ids.len();
                    seq
                })
                .collect()
        };
        let total: usize = batch.iter().map(|ids| ids.len()).sum();

        let mut x = vec![0.0f32; total * h];
        for (i, &id) in batch.iter().flat_map(|ids| ids.iter()).enumerate() {
            self.embedding(id, &mut x[i * h..(i + 1) * h])?;
        }
        ops::layer_norm(
            &mut x,
            &self.embed_norm.gamma,
            &self.embed_norm.beta,
            cfg.eps,
        );

        let heads = cfg.heads;
        let d = h / heads;
        let scale = 1.0 / ((d * 3) as f32).sqrt();
        for (n, layer) in self.layers.iter().enumerate() {
            // The classifier reads only the first ([CLS]) row of each
            // sequence in the last layer, so only those query rows are
            // computed there.
            let last = n + 1 == self.layers.len();
            let rows_of = |seq: &Sequence| if last { 1 } else { seq.len };
            // Where a sequence's output rows start.
            let out_start = |b: usize| if last { b } else { seqs[b].start };
            let out_rows = if last { seqs.len() } else { total };
            let qkv = layer.qkv.forward(&x, total, threads);
            let positions: Vec<(Vec<f32>, Vec<f32>)> = seqs
                .iter()
                .map(|seq| {
                    (
                        seq.gather(&layer.pos_key, h),
                        seq.gather(&layer.pos_query, h),
                    )
                })
                .collect();

            let contexts: Vec<Vec<f32>> = (0..seqs.len() * heads)
                .into_par_iter()
                .map(|task| {
                    let (b, head) = (task / heads, task % heads);
                    let seq = &seqs[b];
                    let (pos_key, pos_query) = &positions[b];
                    let (s, u, rows) = (seq.len, seq.columns.len(), rows_of(seq));
                    let off = head * d;
                    let base = seq.start * 3 * h;
                    let q = &qkv[base + off..];
                    let k = &qkv[base + h + off..];
                    let v = &qkv[base + 2 * h + off..];
                    SCRATCH.with_borrow_mut(|scratch| {
                        let need = rows * s + rows * u + s * u;
                        if scratch.len() < need {
                            scratch.resize(need, 0.0);
                        }
                        // Every element is written by the products before use.
                        let (scores, rest) = scratch.split_at_mut(rows * s);
                        let (c2p, rest) = rest.split_at_mut(rows * u);
                        let p2c = &mut rest[..s * u];
                        ops::matmul_t(scores, q, 3 * h, k, 3 * h, rows, s, d, scale, false, 1);
                        ops::matmul_t(
                            c2p,
                            q,
                            3 * h,
                            &pos_key[off..],
                            h,
                            rows,
                            u,
                            d,
                            scale,
                            false,
                            1,
                        );
                        ops::matmul_t(
                            p2c,
                            k,
                            3 * h,
                            &pos_query[off..],
                            h,
                            s,
                            u,
                            d,
                            scale,
                            false,
                            1,
                        );
                        // In 64 × 64 blocks: a block's position index
                        // depends on i - j only, so the rows of p2c it reads
                        // (64 keys, a window of positions) stay in L1,
                        // where row by row each read was a cache miss.
                        const BLOCK: usize = 64;
                        for i0 in (0..rows).step_by(BLOCK) {
                            for j0 in (0..s).step_by(BLOCK) {
                                for i in i0..(i0 + BLOCK).min(rows) {
                                    let j1 = (j0 + BLOCK).min(s);
                                    let row = &mut scores[i * s + j0..i * s + j1];
                                    let idx = &seq.index[i * s + j0..i * s + j1];
                                    let c2p_row = &c2p[i * u..(i + 1) * u];
                                    for (jj, (r, p)) in row.iter_mut().zip(idx).enumerate() {
                                        let p = *p as usize;
                                        *r += c2p_row[p] + p2c[(j0 + jj) * u + p];
                                    }
                                }
                            }
                        }
                        ops::softmax_rows(scores, s);
                        let mut context = vec![0.0f32; rows * d];
                        ops::matmul(&mut context, d, scores, s, v, 3 * h, rows, d, s);
                        context
                    })
                })
                .collect();
            let mut context = vec![0.0f32; out_rows * h];
            for (task, ctx) in contexts.iter().enumerate() {
                let (b, head) = (task / heads, task % heads);
                for i in 0..rows_of(&seqs[b]) {
                    let row = out_start(b) + i;
                    context[row * h + head * d..row * h + (head + 1) * d]
                        .copy_from_slice(&ctx[i * d..(i + 1) * d]);
                }
            }

            let mut attn = layer.attn_out.forward(&context, out_rows, threads);
            for (b, seq) in seqs.iter().enumerate() {
                let (from, to, len) = (seq.start * h, out_start(b) * h, rows_of(seq) * h);
                for (a, xv) in attn[to..to + len].iter_mut().zip(&x[from..from + len]) {
                    *a += xv;
                }
            }
            ops::layer_norm(
                &mut attn,
                &layer.attn_norm.gamma,
                &layer.attn_norm.beta,
                cfg.eps,
            );
            let mut inter = layer.intermediate.forward(&attn, out_rows, threads);
            inter
                .par_chunks_mut(cfg.intermediate * out_rows.div_ceil(threads))
                .for_each(ops::gelu);
            let mut out = layer.output.forward(&inter, out_rows, threads);
            for (o, a) in out.iter_mut().zip(&attn) {
                *o += a;
            }
            ops::layer_norm(
                &mut out,
                &layer.out_norm.gamma,
                &layer.out_norm.beta,
                cfg.eps,
            );
            x = out;
        }

        // x now holds one ([CLS]) row per sequence.
        let mut pooled = self.pooler.forward(&x, seqs.len(), 1);
        ops::gelu(&mut pooled);
        let labels = cfg.labels.len();
        let logits = self.classifier.forward(&pooled, seqs.len(), 1);
        Ok(logits.chunks_exact(labels).map(<[f32]>::to_vec).collect())
    }
}

/// One sequence of a batch: its rows and its relative positions.
struct Sequence {
    /// First row in the batch.
    start: usize,
    len: usize,
    /// For query i and key j (`i·len + j`), the column of the compacted
    /// positional matrices; the same index serves c2p and p2c.
    index: Vec<u32>,
    /// Rows of the relative embedding table the sequence uses.
    columns: Vec<usize>,
}

impl Sequence {
    fn new(cfg: &Config, start: usize, s: usize) -> Self {
        let span = cfg.span() as i64;
        let mut used = vec![usize::MAX; 2 * cfg.span()];
        let mut columns: Vec<usize> = Vec::new();
        // The position depends only on i - j: one bucket per distance.
        let by_distance: Vec<u32> = (0..2 * s - 1)
            .map(|k| {
                let distance = k as i64 - (s as i64 - 1);
                let b = bucket(distance, cfg.buckets, cfg.max_relative);
                let pos = (b + span).clamp(0, 2 * span - 1) as usize;
                if used[pos] == usize::MAX {
                    used[pos] = columns.len();
                    columns.push(pos);
                }
                used[pos] as u32
            })
            .collect();
        let mut index = vec![0u32; s * s];
        for i in 0..s {
            // distance i - j for j = 0.. runs from i down to i - s + 1.
            let start = i + s - 1;
            for j in 0..s {
                index[i * s + j] = by_distance[start - j];
            }
        }
        Self {
            start,
            len: s,
            index,
            columns,
        }
    }

    /// The rows of a positional table (`2·span × h`) this sequence uses.
    fn gather(&self, table: &[f32], h: usize) -> Vec<f32> {
        let mut out = Vec::with_capacity(self.columns.len() * h);
        for &c in &self.columns {
            out.extend_from_slice(&table[c * h..(c + 1) * h]);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_buckets() {
        // Inside ±mid the distance is kept; beyond, it is log-compressed.
        for r in -128..=128 {
            assert_eq!(bucket(r, 256, 512), r);
        }
        assert_eq!(bucket(129, 256, 512), 129);
        assert_eq!(bucket(511, 256, 512), 255);
        assert_eq!(bucket(-511, 256, 512), -255);
        let mut last = 0;
        for r in 0..512 {
            let b = bucket(r, 256, 512);
            assert!(b >= last && b <= 255);
            last = b;
        }
    }
}
