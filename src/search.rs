//! Local text retrieval: a generic Okapi BM25 + lightweight semantic core.
//!
//! [`TextIndex`] is the business-free primitive: it scores any caller-owned
//! collection of text slices — tool catalog entries, knowledge notes, code
//! fragments — without assuming what a slice means. [`ToolSearchIndex`] is the
//! one adapter the engine itself needs, weighting `name`, `description` and
//! declared schema prose so `tools/search` keeps ranking catalog intent.
//!
//! The semantic layer is deliberately local: padded character trigrams over
//! the same significant-term stream, compared by cosine. Morphology and word
//! order stop mattering (`deletion` ≈ `delete`, `suppression` ≈ `supprimer`)
//! without a model, a network call or a language dictionary, so the score
//! stays deterministic and cheap enough for per-request collections.
//!
//! [`retrieval_registration`] mounts the primitive as an ordinary
//! registration — `text_search` and `text_similarity`, pure functions over
//! the call payload — so a host can serve the same core to its own admitted
//! callers without writing handler plumbing.
//!
//! The second adapter is the optional Top-K `tools/list` projection:
//! [`ToolProjection`] carries the deployment's choice, and
//! [`ToolSearchIndex::search_reranked`] layers the semantic pass on the BM25
//! candidate set so a query-bearing `tools/list` returns only the relevant
//! schemas while `total` still counts every keyword-matching row.

use crate::McpApplicationError;
use crate::backend::InProcessBackend;
use crate::registry::{Registration, ToolSpec};
use anyhow::Result;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

/// Results returned when the caller does not ask for a bound.
pub const DEFAULT_SEARCH_LIMIT: usize = 10;
/// Upper bound on `limit`; a caller cannot ask for more than this per query.
pub const MAX_SEARCH_LIMIT: usize = 100;
/// Upper bound on the query text; a longer intent string is refused rather
/// than truncated, so a typo cannot silently change retrieval.
pub const MAX_SEARCH_QUERY_BYTES: usize = 1024;
/// Default size of a `tools/list` Top-K projection.
pub const DEFAULT_PROJECTION_LIMIT: usize = 10;

/// How `tools/list` projects the served catalog.
///
/// Every deployment starts in [`ToolProjection::Full`] — the traditional
/// full catalog — so an existing client sees no change. A host opts into
/// on-demand projection explicitly; even then a query-less `tools/list`
/// still returns the full catalog, and an entry omitted from a projection
/// remains callable through `tools/call`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ToolProjection {
    /// The traditional full list: every catalog entry, unchanged.
    #[default]
    Full,
    /// A `tools/list` request carrying a `query` returns only its top `limit`
    /// scored entries, complete and callable.
    TopK { limit: usize },
}

/// Bounds on a caller-supplied collection the retrieval tools index for one
/// call. They are fail-closed admission limits, not hints: an oversized
/// collection is refused whole rather than partially scored.
pub const MAX_RETRIEVAL_DOCUMENTS: usize = 512;
/// Upper bound on one caller-supplied text slice, in bytes.
pub const MAX_RETRIEVAL_DOCUMENT_BYTES: usize = 64 * 1024;
/// Upper bound on the total bytes one retrieval call may carry.
pub const MAX_RETRIEVAL_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// All-pairs similarity reports the whole upper triangle, so the collection
/// it runs on is kept small by declaration.
pub const MAX_SIMILARITY_DOCUMENTS: usize = 64;
/// Upper bound on pairs one similarity call may return per page.
pub const MAX_SIMILARITY_PAIRS: usize = 256;
/// The pair count the largest admitted collection yields — the whole upper
/// triangle — and therefore the bound on the `offset` paging parameter.
pub const MAX_SIMILARITY_TOTAL_PAIRS: usize =
    MAX_SIMILARITY_DOCUMENTS * (MAX_SIMILARITY_DOCUMENTS - 1) / 2;

/// The tool names [`retrieval_registration`] declares. They are generic by
/// design — the crate cannot know what a host calls anything else — and a
/// second registration wanting the same names collides at startup like any
/// other duplicate.
pub const TEXT_SEARCH_TOOL: &str = "text_search";
pub const TEXT_SIMILARITY_TOOL: &str = "text_similarity";

const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
/// How far hybrid retrieval lets semantic evidence outweigh the exact-match
/// score: semantics rescue paraphrases, BM25 anchors precision.
const SEMANTIC_BLEND: f64 = 0.85;
/// Beyond this many rows the hybrid candidate pool is keyword-derived only,
/// so a large embedded index never pays a full semantic scan per query.
const SEMANTIC_SCAN_LIMIT: usize = 512;

/// How much the semantic pass can move a projection candidate relative to
/// its normalized BM25 score. Kept below 1 so relevance remains the primary
/// signal, while a candidate that is clearly nearer the intent can still
/// overtake a slightly stronger raw term-frequency match.
const SEMANTIC_RERANK_WEIGHT: f64 = 0.85;
/// Reranking needs a wider candidate net than the answer itself, or a
/// lower-BM25 row that semantically matches the intent could never be
/// promoted. The candidate bound stays under [`MAX_SEARCH_LIMIT`].
const RERANK_CANDIDATES_PER_HIT: usize = 4;
const RERANK_CANDIDATE_FLOOR: usize = 16;

/// A match in the tool name is a stronger intent signal than one in prose;
/// `tools/list` descriptions are often generic, names are chosen.
const NAME_WEIGHT: u32 = 3;
const DESCRIPTION_WEIGHT: u32 = 2;
const SCHEMA_WEIGHT: u32 = 1;

/// Stable English function words that carry no retrieval signal. Removing
/// them keeps conversational intent ("what tool can delete a conversation?")
/// from rewarding whichever tool happens to contain "a" or "to".
const STOPWORDS: &[&str] = &[
    "a", "all", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "i",
    "in", "is", "it", "its", "me", "my", "of", "on", "or", "our", "that", "the", "this", "to",
    "was", "we", "were", "what", "which", "will", "with", "you", "your",
];

/// One scored row of a searched collection, identified by its declaration
/// index.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoredMatch {
    pub index: usize,
    pub score: f64,
}

/// Kept for the `tools/search` callers the type was first named after.
pub type ToolMatch = ScoredMatch;

/// The ranked matches for one query plus the number of rows that matched at
/// all, before `limit` truncation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchResults {
    pub total: usize,
    pub matches: Vec<ScoredMatch>,
}

/// One caller-owned text fragment feeding an index row. `weight` scales the
/// fragment's term contribution — a name can outrank prose without the index
/// knowing what either is. A `weight` of zero contributes nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextSlice {
    pub text: String,
    pub weight: u32,
}

impl TextSlice {
    pub fn new(text: impl Into<String>, weight: u32) -> Self {
        Self {
            text: text.into(),
            weight,
        }
    }
}

/// The immutable hybrid index over one caller-supplied collection. It is the
/// shared core every retrieval surface in this crate ranks with: keyword
/// scoring is Okapi BM25, semantic scoring is cosine similarity over padded
/// character trigrams, and neither knows anything about the caller's domain.
pub struct TextIndex {
    documents: Vec<Document>,
    idf: HashMap<String, f64>,
    average_length: f64,
}

struct Document {
    frequencies: HashMap<String, u32>,
    length: u32,
    semantic: HashMap<String, u32>,
    semantic_norm: f64,
}

impl TextIndex {
    /// Build the index over plain text slices, each contributing weight 1.
    pub fn build<T: AsRef<str>>(documents: &[T]) -> Self {
        Self::build_weighted(
            &documents
                .iter()
                .map(|text| vec![TextSlice::new(text.as_ref(), 1)])
                .collect::<Vec<_>>(),
        )
    }

    /// Build the index over weighted field sets in declaration order.
    pub fn build_weighted(documents: &[Vec<TextSlice>]) -> Self {
        let documents: Vec<Document> = documents.iter().map(|s| document(s)).collect();
        let average_length = if documents.is_empty() {
            0.0
        } else {
            documents
                .iter()
                .map(|document| f64::from(document.length))
                .sum::<f64>()
                / documents.len() as f64
        };
        let mut document_frequency: HashMap<String, usize> = HashMap::new();
        for document in &documents {
            for term in document.frequencies.keys() {
                *document_frequency.entry(term.clone()).or_default() += 1;
            }
        }
        let total = documents.len() as f64;
        let idf = document_frequency
            .into_iter()
            .map(|(term, frequency)| {
                let frequency = frequency as f64;
                (
                    term,
                    (1.0 + (total - frequency + 0.5) / (frequency + 0.5)).ln(),
                )
            })
            .collect();
        Self {
            documents,
            idf,
            average_length,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.documents.is_empty()
    }

    pub fn len(&self) -> usize {
        self.documents.len()
    }

    /// Score every row against `query` and return at most `limit` rows,
    /// ordered by descending BM25 score with declaration order as the
    /// deterministic tie-break. `total` counts every positively-scored row.
    pub fn search(&self, query: &str, limit: usize) -> SearchResults {
        let mut terms = significant_terms(query);
        terms.sort();
        terms.dedup();
        let average_length = self.average_length.max(1.0);
        let mut matches = Vec::new();
        if !terms.is_empty() {
            for (index, document) in self.documents.iter().enumerate() {
                let score: f64 = terms
                    .iter()
                    .filter_map(|term| {
                        let idf = self.idf.get(term)?;
                        let frequency = f64::from(*document.frequencies.get(term)?);
                        let normalization = frequency
                            + BM25_K1
                                * (1.0 - BM25_B
                                    + BM25_B * f64::from(document.length) / average_length);
                        Some(idf * frequency * (BM25_K1 + 1.0) / normalization)
                    })
                    .sum();
                if score > 0.0 && score.is_finite() {
                    matches.push(ScoredMatch { index, score });
                }
            }
            matches.sort_by(|left, right| {
                right
                    .score
                    .total_cmp(&left.score)
                    .then_with(|| left.index.cmp(&right.index))
            });
        }
        let total = matches.len();
        matches.truncate(limit.min(MAX_SEARCH_LIMIT));
        SearchResults { total, matches }
    }

    /// Hybrid retrieval: BM25 nominates candidates, then each is rescored as
    /// `SEMANTIC_BLEND * cosine + (1 - blend) * normalized BM25`. Within
    /// `SEMANTIC_SCAN_LIMIT` rows the candidate pool is the whole index, so a
    /// paraphrase sharing no whole token can still surface; larger indexes
    /// rerank the keyword candidates only.
    pub fn search_hybrid(&self, query: &str, limit: usize) -> SearchResults {
        let bound = limit.min(MAX_SEARCH_LIMIT);
        let query_vector = semantic_vector(query);
        let query_norm = vector_norm(&query_vector);
        if query_norm == 0.0 {
            return SearchResults::default();
        }
        let keyword = self.search(query, MAX_SEARCH_LIMIT);
        let maximum = keyword.matches.first().map_or(0.0, |hit| hit.score);
        let keyword_scores: HashMap<usize, f64> = keyword
            .matches
            .iter()
            .map(|hit| (hit.index, hit.score / maximum))
            .collect();
        let candidates: Vec<usize> = if self.documents.len() <= SEMANTIC_SCAN_LIMIT {
            (0..self.documents.len()).collect()
        } else {
            keyword.matches.iter().map(|hit| hit.index).collect()
        };
        let mut matches = Vec::new();
        for index in candidates {
            let document = &self.documents[index];
            let semantic = if document.semantic_norm > 0.0 {
                dot_product(&query_vector, &document.semantic)
                    / (query_norm * document.semantic_norm)
            } else {
                0.0
            };
            let score = SEMANTIC_BLEND * semantic
                + (1.0 - SEMANTIC_BLEND) * keyword_scores.get(&index).copied().unwrap_or(0.0);
            if score > 0.0 && score.is_finite() {
                matches.push(ScoredMatch { index, score });
            }
        }
        matches.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| left.index.cmp(&right.index))
        });
        let total = matches.len();
        matches.truncate(bound);
        SearchResults { total, matches }
    }

    /// Pairwise semantic similarity between two indexed rows — the score a
    /// deduplication pass thresholds on. Out-of-range indexes return `None`.
    pub fn similarity(&self, left: usize, right: usize) -> Option<f64> {
        let left = self.documents.get(left)?;
        let right = self.documents.get(right)?;
        if left.semantic_norm == 0.0 || right.semantic_norm == 0.0 {
            return Some(0.0);
        }
        Some(
            dot_product(&left.semantic, &right.semantic)
                / (left.semantic_norm * right.semantic_norm),
        )
    }
}

/// One indexed row: its BM25 term frequencies and padded-trigram semantic
/// vector, both accumulated over the same significant-term stream at the
/// declared slice weights.
fn document(slices: &[TextSlice]) -> Document {
    let mut frequencies = HashMap::new();
    let mut semantic = HashMap::new();
    let mut length = 0_u32;
    for slice in slices.iter().filter(|slice| slice.weight > 0) {
        for term in significant_terms(&slice.text) {
            *frequencies.entry(term.clone()).or_default() += slice.weight;
            length += slice.weight;
            for trigram in trigrams(&term) {
                *semantic.entry(trigram).or_default() += slice.weight;
            }
        }
    }
    let semantic_norm = vector_norm(&semantic);
    Document {
        frequencies,
        length,
        semantic,
        semantic_norm,
    }
}

/// Semantic similarity of two free texts that never entered an index —
/// tokenized and vectorized exactly like indexed rows, so the score is
/// comparable across the two surfaces.
pub fn semantic_similarity(left: &str, right: &str) -> f64 {
    cosine(&semantic_vector(left), &semantic_vector(right))
}

/// Build a host-mountable registration serving the generic primitive: an
/// admitted caller passes an arbitrary text-slice collection per call and
/// gets back hybrid rankings (`text_search`) or pairwise semantic similarity
/// (`text_similarity`). The tools are pure functions over their arguments —
/// no storage, no ambient state, no host semantics — and neither is
/// effect-bearing, so a lost answer is safe to retry. The host picks the
/// service name, version and caller allowlist; admission stays the
/// registry's job.
///
/// Each `documents` item is either a plain string or an object carrying its
/// text under `text` — the only shapes the primitive recognizes.
pub fn retrieval_registration(
    name: impl Into<String>,
    version: impl Into<String>,
    callers: Vec<String>,
) -> Result<Registration> {
    let search = ToolSpec::declared(
        TEXT_SEARCH_TOOL,
        Some("Rank caller-supplied text slices by keyword and semantic relevance to a query"),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "documents": {"type": "array", "maxItems": MAX_RETRIEVAL_DOCUMENTS},
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SEARCH_QUERY_BYTES,
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SEARCH_LIMIT},
                "mode": {"type": "string", "enum": ["keyword", "hybrid"]},
            },
            "required": ["documents", "query"],
        }),
        false,
        false,
    )?;
    let similarity = ToolSpec::declared(
        TEXT_SIMILARITY_TOOL,
        Some(
            "Score pairwise semantic similarity across caller-supplied text slices for deduplication",
        ),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "documents": {"type": "array", "maxItems": MAX_SIMILARITY_DOCUMENTS},
                "left": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_RETRIEVAL_DOCUMENT_BYTES,
                },
                "right": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_RETRIEVAL_DOCUMENT_BYTES,
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SIMILARITY_PAIRS},
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_SIMILARITY_TOTAL_PAIRS,
                },
            },
        }),
        false,
        false,
    )?;
    Registration::new(
        name,
        version,
        vec![search, similarity],
        callers,
        InProcessBackend::new(|request| match request.tool {
            TEXT_SEARCH_TOOL => search_documents(request.arguments),
            TEXT_SIMILARITY_TOOL => similar_documents(request.arguments),
            _ => Err(McpApplicationError::permanent(
                "remote_operation_not_allowed",
                "routing",
            )),
        }),
    )
}

fn invalid_arguments() -> McpApplicationError {
    McpApplicationError::permanent("flr_retrieval_arguments_invalid", "argument_validation")
}

fn search_documents(
    arguments: &Map<String, Value>,
) -> std::result::Result<Value, McpApplicationError> {
    let documents = document_texts(arguments)?;
    let query = arguments
        .get("query")
        .and_then(Value::as_str)
        .ok_or_else(invalid_arguments)?;
    let limit = arguments
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_SEARCH_LIMIT as u64) as usize;
    let mode = arguments
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("hybrid");
    let index = TextIndex::build(&documents);
    let found = match mode {
        "keyword" => index.search(query, limit),
        _ => index.search_hybrid(query, limit),
    };
    Ok(json!({
        "query": query,
        "limit": limit.min(MAX_SEARCH_LIMIT),
        "mode": mode,
        "total": found.total,
        "matches": found
            .matches
            .iter()
            .map(|hit| json!({"index": hit.index, "score": rounded_score(hit.score)}))
            .collect::<Vec<_>>(),
    }))
}

fn similar_documents(
    arguments: &Map<String, Value>,
) -> std::result::Result<Value, McpApplicationError> {
    match (arguments.get("left"), arguments.get("right")) {
        (Some(left), Some(right)) => {
            let (Some(left), Some(right)) = (left.as_str(), right.as_str()) else {
                return Err(invalid_arguments());
            };
            Ok(json!({"score": rounded_score(semantic_similarity(left, right))}))
        }
        (None, None) => {
            let documents = document_texts(arguments)?;
            if documents.len() < 2 {
                return Err(invalid_arguments());
            }
            let index = TextIndex::build(&documents);
            let mut pairs: Vec<(usize, usize, f64)> = Vec::new();
            for left in 0..documents.len() {
                for right in (left + 1)..documents.len() {
                    let score = index.similarity(left, right).unwrap_or(0.0);
                    pairs.push((left, right, score));
                }
            }
            pairs.sort_by(|a, b| {
                b.2.total_cmp(&a.2)
                    .then_with(|| a.0.cmp(&b.0))
                    .then_with(|| a.1.cmp(&b.1))
            });
            let limit = arguments
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(MAX_SIMILARITY_PAIRS as u64) as usize;
            let offset = arguments.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let total = pairs.len();
            // The ranked triangle is deterministic, so `limit` + `offset`
            // page the whole result — `total` always counts every pair.
            let page: Vec<_> = pairs
                .into_iter()
                .skip(offset)
                .take(limit.min(MAX_SIMILARITY_PAIRS))
                .collect();
            Ok(json!({
                "total": total,
                "offset": offset,
                "pairs": page
                    .iter()
                    .map(|(left, right, score)| json!({
                        "left": left,
                        "right": right,
                        "score": rounded_score(*score),
                    }))
                    .collect::<Vec<_>>(),
            }))
        }
        _ => Err(invalid_arguments()),
    }
}

/// Each collection item is a plain text slice or an object carrying its text
/// under `text` — the only shapes the primitive recognizes. Anything else,
/// or a slice over the byte bound, refuses the whole call.
fn document_texts(
    arguments: &Map<String, Value>,
) -> std::result::Result<Vec<String>, McpApplicationError> {
    let items = arguments
        .get("documents")
        .and_then(Value::as_array)
        .ok_or_else(invalid_arguments)?;
    let mut texts = Vec::with_capacity(items.len());
    let mut total_bytes = 0_usize;
    for item in items {
        let text = item
            .as_str()
            .or_else(|| item.get("text").and_then(Value::as_str))
            .ok_or_else(invalid_arguments)?;
        total_bytes += text.len();
        if text.len() > MAX_RETRIEVAL_DOCUMENT_BYTES || total_bytes > MAX_RETRIEVAL_TOTAL_BYTES {
            return Err(invalid_arguments());
        }
        texts.push(text.to_owned());
    }
    Ok(texts)
}

/// The `tools/search` adapter: one [`TextIndex`] over catalog documents
/// whose weighted slices are `name`, `title`/`description` and declared
/// schema prose. The index itself stays blind to what a tool is.
pub struct ToolSearchIndex {
    index: TextIndex,
}

impl ToolSearchIndex {
    /// Build the index from catalog entries in declaration order. Entry
    /// fields are read defensively: a malformed or missing description just
    /// contributes no terms rather than failing the service.
    pub fn build(catalog: &[Value]) -> Self {
        let slices: Vec<Vec<TextSlice>> = catalog.iter().map(tool_slices).collect();
        Self {
            index: TextIndex::build_weighted(&slices),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// See [`TextIndex::search`].
    pub fn search(&self, query: &str, limit: usize) -> SearchResults {
        self.index.search(query, limit)
    }

    /// The same catalog ranked by the hybrid score — the generic core's
    /// semantic layer applied to tool intent. See [`TextIndex::search_hybrid`].
    pub fn search_hybrid(&self, query: &str, limit: usize) -> SearchResults {
        self.index.search_hybrid(query, limit)
    }

    /// Rerank the BM25 candidate set with the semantic pass: cosine
    /// similarity between the padded character trigrams of the query and
    /// each candidate's indexed fields. Unlike [`Self::search_hybrid`] the
    /// pass reorders keyword candidates only — it never admits a row BM25
    /// scored zero, so `total` still counts every positively-matched row
    /// and a caller keeps the "top subset of N relevant" distinction a
    /// `tools/list` projection reports.
    ///
    /// The returned `score` is the normalized BM25 score plus the weighted
    /// semantic similarity. Ties keep declaration order, making repeated
    /// queries deterministic.
    pub fn search_reranked(&self, query: &str, limit: usize) -> SearchResults {
        let limit = limit.clamp(1, MAX_SEARCH_LIMIT);
        let candidate_limit = limit
            .saturating_mul(RERANK_CANDIDATES_PER_HIT)
            .saturating_add(RERANK_CANDIDATE_FLOOR)
            .clamp(limit, MAX_SEARCH_LIMIT);
        let candidates = self.index.search(query, candidate_limit);
        let mut terms = significant_terms(query);
        terms.sort();
        terms.dedup();
        let mut query_semantic: HashMap<String, u32> = HashMap::new();
        for term in &terms {
            for trigram in trigrams(term) {
                *query_semantic.entry(trigram).or_default() += 1;
            }
        }
        let query_norm = vector_norm(&query_semantic);
        let strongest = candidates
            .matches
            .iter()
            .map(|hit| hit.score)
            .fold(0.0, f64::max);
        let mut matches = candidates
            .matches
            .into_iter()
            .map(|hit| {
                let normalized = if strongest > 0.0 {
                    hit.score / strongest
                } else {
                    0.0
                };
                let document = &self.index.documents[hit.index];
                let semantic = if query_norm > 0.0 && document.semantic_norm > 0.0 {
                    dot_product(&query_semantic, &document.semantic)
                        / (query_norm * document.semantic_norm)
                } else {
                    0.0
                };
                ScoredMatch {
                    index: hit.index,
                    score: normalized + SEMANTIC_RERANK_WEIGHT * semantic,
                }
            })
            .collect::<Vec<_>>();
        matches.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| left.index.cmp(&right.index))
        });
        matches.truncate(limit);
        SearchResults {
            total: candidates.total,
            matches,
        }
    }
}

impl Default for ToolSearchIndex {
    fn default() -> Self {
        Self::build(&[])
    }
}

fn tool_slices(entry: &Value) -> Vec<TextSlice> {
    let mut slices = Vec::new();
    if let Some(name) = entry.get("name").and_then(Value::as_str) {
        slices.push(TextSlice::new(name, NAME_WEIGHT));
    }
    if let Some(title) = entry.get("title").and_then(Value::as_str) {
        slices.push(TextSlice::new(title, DESCRIPTION_WEIGHT));
    }
    if let Some(description) = entry.get("description").and_then(Value::as_str) {
        slices.push(TextSlice::new(description, DESCRIPTION_WEIGHT));
    }
    if let Some(schema) = entry.get("inputSchema") {
        let mut terms = Vec::new();
        collect_schema_terms(schema, &mut terms);
        if !terms.is_empty() {
            slices.push(TextSlice::new(terms.join(" "), SCHEMA_WEIGHT));
        }
    }
    slices
}

/// Walk a declared input schema for the prose a caller might search by:
/// property names, property titles/descriptions and enum labels. Type
/// names (`string`, `object`, …) are deliberately not indexed — they are
/// shared by every tool and would only wash the ranking out.
fn collect_schema_terms(value: &Value, terms: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                match key.as_str() {
                    "properties" => {
                        if let Some(properties) = value.as_object() {
                            for (name, schema) in properties {
                                terms.extend(tokenize(name));
                                collect_schema_terms(schema, terms);
                            }
                        }
                    }
                    "description" | "title" => {
                        if let Some(text) = value.as_str() {
                            terms.extend(tokenize(text));
                        }
                    }
                    "enum" => {
                        if let Some(values) = value.as_array() {
                            for value in values {
                                if let Some(text) = value.as_str() {
                                    terms.extend(tokenize(text));
                                }
                            }
                        }
                    }
                    _ => collect_schema_terms(value, terms),
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                collect_schema_terms(value, terms);
            }
        }
        _ => {}
    }
}

/// The significant terms of one text: tokenized, stopword-free, in order of
/// appearance. Queries and documents share this exact pipeline so a term
/// means the same thing on both sides.
fn significant_terms(text: &str) -> Vec<String> {
    tokenize(text)
        .into_iter()
        .filter(|term| !is_stopword(term))
        .collect()
}

fn is_stopword(term: &str) -> bool {
    STOPWORDS.contains(&term)
}

/// The semantic vector of one text: padded character trigram counts over its
/// significant terms. Shared affixes line up across inflections and scripts,
/// which is what lets a keyword-light paraphrase still score.
fn semantic_vector(text: &str) -> HashMap<String, u32> {
    let mut vector: HashMap<String, u32> = HashMap::new();
    for term in significant_terms(text) {
        for trigram in trigrams(&term) {
            *vector.entry(trigram).or_default() += 1;
        }
    }
    vector
}

/// Padded character trigrams of one token — `#ab#` yields `#ab` and `ab#`.
fn trigrams(token: &str) -> Vec<String> {
    let padded: Vec<char> = std::iter::once('#')
        .chain(token.chars())
        .chain(std::iter::once('#'))
        .collect();
    padded
        .windows(3)
        .map(|window| window.iter().collect())
        .collect()
}

fn vector_norm(vector: &HashMap<String, u32>) -> f64 {
    vector
        .values()
        .map(|count| f64::from(*count).powi(2))
        .sum::<f64>()
        .sqrt()
}

fn dot_product(left: &HashMap<String, u32>, right: &HashMap<String, u32>) -> f64 {
    let (small, large) = if left.len() <= right.len() {
        (left, right)
    } else {
        (right, left)
    };
    small
        .iter()
        .map(|(term, count)| f64::from(*count) * f64::from(*large.get(term).unwrap_or(&0)))
        .sum()
}

fn cosine(left: &HashMap<String, u32>, right: &HashMap<String, u32>) -> f64 {
    let norms = vector_norm(left) * vector_norm(right);
    if norms == 0.0 {
        0.0
    } else {
        dot_product(left, right) / norms
    }
}

/// Split text into lowercase retrieval terms.
///
/// ASCII runs become words (split on `snake_case`, camelCase and
/// letter/digit boundaries), so `subagent_delegate` is searchable as
/// `subagent`, `delegate`. Non-ASCII runs — CJK text above all —
/// become character bigrams, which gives a wordless language useful
/// overlap without inventing a dictionary. Single-character wide runs stay
/// as one term so a one-word query is still retrievable.
fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut ascii = String::new();
    let mut wide = Vec::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            if !wide.is_empty() {
                flush_wide(&mut wide, &mut tokens);
            }
            ascii.push(character);
        } else if character.is_alphanumeric() {
            if !ascii.is_empty() {
                flush_ascii(&mut ascii, &mut tokens);
            }
            wide.push(character);
        } else {
            if !ascii.is_empty() {
                flush_ascii(&mut ascii, &mut tokens);
            }
            if !wide.is_empty() {
                flush_wide(&mut wide, &mut tokens);
            }
        }
    }
    if !ascii.is_empty() {
        flush_ascii(&mut ascii, &mut tokens);
    }
    if !wide.is_empty() {
        flush_wide(&mut wide, &mut tokens);
    }
    tokens
}

fn flush_ascii(run: &mut String, tokens: &mut Vec<String>) {
    let characters: Vec<char> = run.chars().collect();
    let mut word = String::new();
    for (index, character) in characters.iter().enumerate() {
        let boundary = index > 0
            && ((character.is_ascii_uppercase() && characters[index - 1].is_ascii_lowercase())
                || (character.is_ascii_digit() != characters[index - 1].is_ascii_digit()));
        if boundary {
            push_ascii_word(&mut word, tokens);
        }
        word.push(character.to_ascii_lowercase());
    }
    push_ascii_word(&mut word, tokens);
    run.clear();
}

fn push_ascii_word(word: &mut String, tokens: &mut Vec<String>) {
    // One-letter ASCII fragments ("a", "x") are noise; meaningful ids are
    // at least two characters.
    if word.len() >= 2 {
        tokens.push(std::mem::take(word));
    } else {
        word.clear();
    }
}

fn flush_wide(run: &mut Vec<char>, tokens: &mut Vec<String>) {
    match run.len() {
        0 => {}
        1 => tokens.push(run[0].to_string()),
        _ => {
            for pair in run.windows(2) {
                tokens.push(pair.iter().collect());
            }
        }
    }
    run.clear();
}

/// Keep a published score compact and deterministic across serializers
/// without pretending to more precision than the ranking uses.
pub(crate) fn rounded_score(score: f64) -> f64 {
    (score * 1_000_000.0).round() / 1_000_000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{CallerContext, Registry};
    use crate::{McpToolCallContext, Registration};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn tool(name: &str, description: &str) -> Value {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {},
                "required": []
            }
        })
    }

    fn names<'a>(catalog: &'a [Value], results: &SearchResults) -> Vec<&'a str> {
        results
            .matches
            .iter()
            .map(|hit| catalog[hit.index]["name"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn bm25_ranks_the_intent_matching_tool_first() {
        let catalog = vec![
            tool(
                "conversation_list",
                "List every conversation in the workspace",
            ),
            tool(
                "conversation_delete",
                "Delete a conversation and all of its messages",
            ),
            tool(
                "email_send",
                "Send an email message to one or more recipients",
            ),
            tool("file_read", "Read a file from the local disk"),
        ];
        let index = ToolSearchIndex::build(&catalog);
        let results = index.search("remove a conversation with all messages", 3);
        assert_eq!(results.total, 2, "only the conversation tools match");
        assert_eq!(results.matches.len(), 2);
        assert_eq!(names(&catalog, &results)[0], "conversation_delete");
    }

    #[test]
    fn natural_language_recall_at_three_is_complete_over_a_large_catalog() {
        let intents = [
            (
                "send an email to a teammate",
                "mail_send",
                "Send an email message to recipients",
            ),
            (
                "schedule a calendar meeting",
                "calendar_create",
                "Schedule a calendar meeting with attendees",
            ),
            (
                "search the web for a page",
                "web_search",
                "Search the web for pages and snippets",
            ),
            (
                "read a local file from disk",
                "file_read",
                "Read a local file from disk",
            ),
            (
                "write text into a file",
                "file_write",
                "Write text content into a file",
            ),
            (
                "run a shell command in a terminal",
                "shell_exec",
                "Run a shell command in a terminal",
            ),
            (
                "translate text into French",
                "text_translate",
                "Translate text into another language",
            ),
            (
                "summarize a long document",
                "document_summarize",
                "Summarize a long document",
            ),
            (
                "query the customer database",
                "sql_query",
                "Query the customer database with SQL",
            ),
            (
                "delete a calendar event",
                "calendar_delete",
                "Delete a calendar event",
            ),
            (
                "create a git branch",
                "git_branch_create",
                "Create a git branch",
            ),
            (
                "upload a file to object storage",
                "storage_upload",
                "Upload a file to object storage",
            ),
        ];
        let mut catalog: Vec<Value> = intents
            .iter()
            .map(|(_, name, description)| tool(name, description))
            .collect();
        for number in 0..96 {
            catalog.push(tool(
                &format!("inventory_{number:03}"),
                "Synthetic inventory bookkeeping operation for unrelated records",
            ));
        }
        assert_eq!(catalog.len(), 108);
        let index = ToolSearchIndex::build(&catalog);
        let mut recalled = 0;
        for (query, expected, _) in intents {
            let results = index.search(query, 3);
            if names(&catalog, &results).contains(&expected) {
                recalled += 1;
            }
        }
        assert_eq!(
            recalled,
            intents.len(),
            "recall@3 must find every intended tool in a 108-tool catalog"
        );
    }

    #[test]
    fn wide_text_is_indexed_as_character_bigrams() {
        let catalog = vec![
            tool("conversation_delete", "删除一个会话以及其中的所有消息"),
            tool("conversation_list", "列出工作区中的全部会话"),
            tool("email_send", "发送一封电子邮件"),
        ];
        let index = ToolSearchIndex::build(&catalog);
        let results = index.search("删除会话", 3);
        assert_eq!(names(&catalog, &results)[0], "conversation_delete");
    }

    #[test]
    fn schema_property_names_and_prose_are_searchable() {
        let catalog = vec![
            json!({
                "name": "record_create",
                "description": "Store a record",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "conversationId": {
                            "type": "string",
                            "description": "Conversation selector"
                        },
                        "payload": {"type": "string"}
                    },
                    "required": ["conversationId"]
                }
            }),
            json!({
                "name": "record_list",
                "description": "List stored records",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {},
                    "required": []
                }
            }),
        ];
        let index = ToolSearchIndex::build(&catalog);
        let results = index.search("conversation selector", 2);
        assert_eq!(names(&catalog, &results)[0], "record_create");
    }

    #[test]
    fn tokenizer_normalizes_names_and_removes_function_words() {
        let tokens = tokenize("inputSchema");
        assert!(tokens.contains(&"input".to_owned()));
        assert!(tokens.contains(&"schema".to_owned()));
        let wide = tokenize("删除会话");
        assert!(wide.contains(&"删除".to_owned()));
        assert!(wide.contains(&"会话".to_owned()));
        assert!(significant_terms("the and of").is_empty());
    }

    #[test]
    fn search_reports_total_matches_and_honours_the_bound() {
        let catalog = vec![
            tool(
                "conversation_delete",
                "Delete a conversation and its messages",
            ),
            tool("conversation_list", "List every conversation"),
            tool("file_read", "Read a file"),
        ];
        let index = ToolSearchIndex::build(&catalog);
        let all = index.search("conversation", MAX_SEARCH_LIMIT);
        assert_eq!(all.total, 2);
        let bounded = index.search("conversation", 1);
        assert_eq!(bounded.total, 2);
        assert_eq!(bounded.matches.len(), 1);
        // Equally-scored rows keep declaration order, so repeated queries
        // project the same subset.
        let tied = vec![
            tool("first_remove", "Remove a conversation"),
            tool("second_remove", "Remove a conversation"),
        ];
        let tied_index = ToolSearchIndex::build(&tied);
        assert_eq!(
            names(&tied, &tied_index.search("remove conversation", 1)),
            vec!["first_remove"]
        );
        assert_eq!(index.search("zzzznonexistent", 5).total, 0);
        assert!(index.search("", 5).matches.is_empty());
        assert_eq!(ToolSearchIndex::default().len(), 0);
        assert!(ToolSearchIndex::default().is_empty());
    }

    #[test]
    fn the_generic_index_scores_any_caller_supplied_collection() {
        // No catalog shape anywhere: plain text slices are the whole input
        // contract, and indexes — not names — identify the rows.
        let documents = [
            "fn dedupe_records removes duplicate knowledge entries",
            "renders the quarterly invoice as a PDF",
            "selects the most relevant context slices for a prompt",
        ];
        let index = TextIndex::build(&documents);
        assert_eq!(index.len(), 3);
        let results = index.search("pick relevant context slices", 2);
        assert_eq!(results.matches[0].index, 2);
        let hybrid = index.search_hybrid("pick relevant context slices", 2);
        assert_eq!(hybrid.matches[0].index, 2);
        assert_eq!(index.search("", 3).total, 0);
        assert_eq!(index.search_hybrid("", 3).total, 0);
        assert!(TextIndex::build::<&str>(&[]).is_empty());
    }

    #[test]
    fn weighted_slices_let_one_field_outrank_another() {
        let documents = vec![
            vec![
                TextSlice::new("conversation", 3),
                TextSlice::new("list rows", 1),
            ],
            vec![
                TextSlice::new("inventory", 3),
                TextSlice::new("conversation", 1),
            ],
        ];
        let index = TextIndex::build_weighted(&documents);
        assert_eq!(index.search("conversation", 2).matches[0].index, 0);
    }

    #[test]
    fn hybrid_search_surfaces_paraphrases_keyword_matching_misses() {
        let documents = [
            "utility for the deletion of conversations",
            "unrelated inventory bookkeeping entry",
        ];
        let index = TextIndex::build(&documents);
        // `delete`/`deletion` and `conversation`/`conversations` share no
        // whole token, so pure BM25 recall is empty; only the trigram
        // semantic layer can find the paraphrase.
        assert_eq!(index.search("delete a conversation", 2).total, 0);
        let hybrid = index.search_hybrid("delete a conversation", 2);
        assert_eq!(hybrid.matches[0].index, 0);
        assert!(hybrid.matches[0].score > 0.0);
    }

    #[test]
    fn semantic_near_neighbors_across_languages() {
        // The semantic layer carries no dictionary: a paraphrase is the
        // nearest neighbor in every script it is given, on shared affixes
        // alone — including where keyword recall is zero (en, fr) and where
        // bigram overlap is partial (zh).
        let cases: [(&str, &str, [&str; 2]); 3] = [
            (
                "en",
                "permanently delete a conversation",
                [
                    "utility for the deletion of conversations",
                    "unrelated inventory bookkeeping entry",
                ],
            ),
            (
                "fr",
                "supprimer une conversation",
                [
                    "outil de suppression des conversations",
                    "inventaire des enregistrements comptables",
                ],
            ),
            (
                "zh",
                "删除会话与消息",
                ["移除了全部会话记录", "发送电子邮件给收件人"],
            ),
        ];
        for (language, query, documents) in cases {
            let index = TextIndex::build(&documents);
            let hybrid = index.search_hybrid(query, 2);
            assert_eq!(
                hybrid.matches[0].index, 0,
                "{language}: the paraphrase must be the nearest semantic neighbor"
            );
            assert!(
                semantic_similarity(query, documents[0]) > semantic_similarity(query, documents[1]),
                "{language}: the near-neighbor pair must outscore the unrelated document"
            );
            assert!(
                index.similarity(0, 1).unwrap() < index.similarity(0, 0).unwrap(),
                "{language}: self-similarity must dominate the unrelated pair"
            );
        }
    }

    #[test]
    fn pairwise_similarity_detects_near_duplicates() {
        let documents = [
            "delete a conversation and all of its messages",
            "delete a conversation with every message it holds",
            "upload a file to remote object storage",
        ];
        let index = TextIndex::build(&documents);
        let near_duplicate = index.similarity(0, 1).unwrap();
        let unrelated = index.similarity(0, 2).unwrap();
        assert!(near_duplicate > unrelated);
        assert!(near_duplicate > 0.3, "a real paraphrase must score clearly");
        assert!((index.similarity(0, 0).unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(index.similarity(0, 1), index.similarity(1, 0));
        assert_eq!(index.similarity(0, documents.len()), None);
        // The free-text form agrees with the indexed one on the same pair.
        let free = semantic_similarity(documents[0], documents[1]);
        assert!((free - near_duplicate).abs() < 1e-9);
        assert_eq!(semantic_similarity("", "anything"), 0.0);
    }

    fn retrieval_registry() -> Registry {
        Registry::new(vec![
            retrieval_registration("retrieval", "1.0.0", vec!["host-caller".to_owned()]).unwrap(),
        ])
        .unwrap()
    }

    fn caller(provider_id: &str, authenticated: bool) -> CallerContext {
        CallerContext {
            provider_id: provider_id.to_owned(),
            attributes: BTreeMap::new(),
            authenticated,
        }
    }

    fn call(
        registry: &Registry,
        caller: &CallerContext,
        tool: &str,
        arguments: Value,
    ) -> std::result::Result<Value, McpApplicationError> {
        registry.call_tool(
            McpToolCallContext {
                caller,
                cancelled: Arc::new(AtomicBool::new(false)),
            },
            tool,
            &arguments.as_object().cloned().unwrap_or_default(),
        )
    }

    #[test]
    fn text_search_tool_ranks_a_caller_supplied_collection() {
        let registry = retrieval_registry();
        let admitted = caller("host-caller", true);
        // String slices and {"text": ...} objects mix in one collection.
        let result = call(
            &registry,
            &admitted,
            TEXT_SEARCH_TOOL,
            json!({
                "documents": [
                    {"text": "knowledge note about conversation retention policy"},
                    "code fragment that deduplicates conversation entries",
                    "invoice rendering pipeline notes",
                ],
                "query": "conversation deduplication",
                "limit": 2,
                "mode": "hybrid",
            }),
        )
        .unwrap();
        assert_eq!(result["mode"], "hybrid");
        assert!(result["total"].as_u64().unwrap() >= 1);
        let first = result["matches"][0]["index"].as_u64().unwrap();
        assert!(first <= 1, "a conversation entry must win the ranking");
        assert!(result["matches"][0]["score"].as_f64().unwrap() > 0.0);
        // The keyword mode is honest about zero recall on a paraphrase.
        let keyword = call(
            &registry,
            &admitted,
            TEXT_SEARCH_TOOL,
            json!({
                "documents": ["utility for the deletion of conversations"],
                "query": "delete a conversation",
                "mode": "keyword",
            }),
        )
        .unwrap();
        assert_eq!(keyword["total"], 0);
        let hybrid = call(
            &registry,
            &admitted,
            TEXT_SEARCH_TOOL,
            json!({
                "documents": ["utility for the deletion of conversations"],
                "query": "delete a conversation",
            }),
        )
        .unwrap();
        assert_eq!(hybrid["total"], 1);
        assert_eq!(hybrid["matches"][0]["index"], 0);
    }

    #[test]
    fn text_similarity_tool_scores_pairs_for_deduplication() {
        let registry = retrieval_registry();
        let admitted = caller("host-caller", true);
        let result = call(
            &registry,
            &admitted,
            TEXT_SIMILARITY_TOOL,
            json!({
                "documents": [
                    "delete a conversation and all of its messages",
                    "delete a conversation with every message it holds",
                    "upload a file to remote object storage",
                ],
            }),
        )
        .unwrap();
        assert_eq!(result["total"], 3);
        let top = &result["pairs"][0];
        assert_eq!(top["left"], 0);
        assert_eq!(top["right"], 1);
        // Single-pair mode scores two free texts without a collection.
        let pair = call(
            &registry,
            &admitted,
            TEXT_SIMILARITY_TOOL,
            json!({
                "left": "delete a conversation",
                "right": "deletion of conversations",
            }),
        )
        .unwrap();
        assert!(pair["score"].as_f64().unwrap() > 0.3);
        let unrelated = call(
            &registry,
            &admitted,
            TEXT_SIMILARITY_TOOL,
            json!({
                "left": "delete a conversation",
                "right": "upload object storage",
            }),
        )
        .unwrap();
        assert!(unrelated["score"].as_f64().unwrap() < pair["score"].as_f64().unwrap());
    }

    /// `limit` bounds one page, not the result: `offset` pages the whole
    /// ranked upper triangle, `total` always counts every pair, and the
    /// page bound is declared in the closed schema.
    #[test]
    fn text_similarity_paginates_the_whole_ranked_triangle() {
        let registry = retrieval_registry();
        let admitted = caller("host-caller", true);
        // 30 slices -> 435 pairs, more than one page can hold.
        let documents: Vec<Value> = (0..30)
            .map(|index| json!(format!("slice {index} unique content token{index}")))
            .collect();
        let first = call(
            &registry,
            &admitted,
            TEXT_SIMILARITY_TOOL,
            json!({"documents": documents}),
        )
        .unwrap();
        assert_eq!(first["total"], 435);
        assert_eq!(
            first["pairs"].as_array().unwrap().len(),
            MAX_SIMILARITY_PAIRS
        );
        let second = call(
            &registry,
            &admitted,
            TEXT_SIMILARITY_TOOL,
            json!({"documents": documents, "offset": MAX_SIMILARITY_PAIRS}),
        )
        .unwrap();
        assert_eq!(second["total"], 435);
        assert_eq!(second["offset"], MAX_SIMILARITY_PAIRS as u64);
        assert_eq!(second["pairs"].as_array().unwrap().len(), 435 - 256);

        // The two pages partition the triangle in score order with no
        // overlap and no pair lost between them.
        let mut seen = std::collections::BTreeSet::new();
        let mut highest = f64::INFINITY;
        for pair in first["pairs"]
            .as_array()
            .unwrap()
            .iter()
            .chain(second["pairs"].as_array().unwrap())
        {
            let left = pair["left"].as_u64().unwrap();
            let right = pair["right"].as_u64().unwrap();
            let score = pair["score"].as_f64().unwrap();
            assert!(score <= highest, "pages keep the ranked order");
            highest = score;
            assert!(seen.insert((left, right)), "no pair repeats across pages");
        }
        assert_eq!(seen.len(), 435, "the pages cover the whole triangle");

        // The paging bound is declared: out-of-range offsets refuse at
        // schema validation, never silently clamp.
        assert!(
            !registry.validate_tool_arguments(
                TEXT_SIMILARITY_TOOL,
                json!({"documents": ["a", "b"], "offset": -1})
                    .as_object()
                    .unwrap(),
            )
        );
        assert!(
            !registry.validate_tool_arguments(
                TEXT_SIMILARITY_TOOL,
                json!({"documents": ["a", "b"], "offset": MAX_SIMILARITY_TOTAL_PAIRS + 1})
                    .as_object()
                    .unwrap(),
            )
        );
    }

    #[test]
    fn retrieval_tools_fail_closed_on_malformed_collections() {
        let registry = retrieval_registry();
        let admitted = caller("host-caller", true);
        // Schema-declared bounds refuse before the handler runs.
        let oversized: Vec<Value> = (0..MAX_RETRIEVAL_DOCUMENTS + 1)
            .map(|index| json!(format!("slice {index}")))
            .collect();
        let too_many = json!({"documents": oversized, "query": "slice"});
        assert!(!registry.validate_tool_arguments(TEXT_SEARCH_TOOL, too_many.as_object().unwrap()));
        let no_query = json!({"documents": ["slice"]});
        assert!(!registry.validate_tool_arguments(TEXT_SEARCH_TOOL, no_query.as_object().unwrap()));
        let bad_limit = json!({"documents": ["slice"], "query": "q", "limit": 0});
        assert!(
            !registry.validate_tool_arguments(TEXT_SEARCH_TOOL, bad_limit.as_object().unwrap())
        );
        let bad_mode = json!({"documents": ["slice"], "query": "q", "mode": "fuzzy"});
        assert!(!registry.validate_tool_arguments(TEXT_SEARCH_TOOL, bad_mode.as_object().unwrap()));
        let too_many_pairs: Vec<Value> = (0..MAX_SIMILARITY_DOCUMENTS + 1)
            .map(|index| json!(format!("slice {index}")))
            .collect();
        assert!(!registry.validate_tool_arguments(
            TEXT_SIMILARITY_TOOL,
            json!({"documents": too_many_pairs}).as_object().unwrap(),
        ));
        // Handler-level shape and byte bounds fail closed as structured
        // errors, never as partial answers.
        for arguments in [
            json!({"documents": [42], "query": "q"}),
            json!({"documents": [{"title": "no text field"}], "query": "q"}),
            json!({
                "documents": ["x".repeat(MAX_RETRIEVAL_DOCUMENT_BYTES + 1)],
                "query": "q",
            }),
            json!({"documents": [{"text": "x".repeat(MAX_RETRIEVAL_DOCUMENT_BYTES + 1)}], "query": "q"}),
        ] {
            let error = call(&registry, &admitted, TEXT_SEARCH_TOOL, arguments).unwrap_err();
            assert_eq!(error.code, "flr_retrieval_arguments_invalid");
            assert!(!error.request_may_have_executed);
        }
        // Similarity needs either a left/right pair or at least two slices.
        for arguments in [
            json!({}),
            json!({"left": "only one side"}),
            json!({"documents": ["a single slice"]}),
        ] {
            let error = call(&registry, &admitted, TEXT_SIMILARITY_TOOL, arguments).unwrap_err();
            assert_eq!(error.code, "flr_retrieval_arguments_invalid");
        }
    }

    #[test]
    fn retrieval_tools_respect_the_owning_allowlist() {
        let registry = retrieval_registry();
        let arguments = json!({"documents": ["a slice"], "query": "slice"});
        // An unadmitted caller — even authenticated and even holding some
        // other registration's token — never reaches the handler.
        let stranger = caller("stranger", true);
        let error = call(&registry, &stranger, TEXT_SEARCH_TOOL, arguments.clone()).unwrap_err();
        assert_eq!(error.code, "remote_operation_not_allowed");
        // The admission verdict is not a claim the caller can make.
        let forged = caller("host-caller", false);
        let error = call(&registry, &forged, TEXT_SEARCH_TOOL, arguments).unwrap_err();
        assert_eq!(error.code, "remote_operation_not_allowed");
    }

    #[test]
    fn a_same_named_retrieval_tool_collides_at_startup() {
        let collision = Registry::new(vec![
            retrieval_registration("retrieval", "1.0.0", vec!["host-caller".to_owned()]).unwrap(),
            Registration::new(
                "other",
                "1.0.0",
                vec![
                    ToolSpec::declared(
                        TEXT_SEARCH_TOOL,
                        None,
                        json!({
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {},
                            "required": [],
                        }),
                        false,
                        false,
                    )
                    .unwrap(),
                ],
                vec!["host-caller".to_owned()],
                InProcessBackend::new(|_| Ok(json!({}))),
            )
            .unwrap(),
        ]);
        let error = collision.err().expect("duplicate tool names fail startup");
        assert_eq!(error.to_string(), "flr_tool_name_collision");
    }

    #[test]
    fn semantic_rerank_promotes_the_typo_related_candidate() {
        let catalog = vec![
            tool("file_remove", "Remove a local file from disk"),
            tool(
                "conversation_delete",
                "Remove a conversation and all of its messages",
            ),
            tool("inventory_count", "Count inventory records"),
        ];
        let index = ToolSearchIndex::build(&catalog);

        // BM25 only sees the exact "remove" term; the mis-typed
        // "conversaton" carries no weight, so the shorter file tool wins on
        // term frequency.
        let raw = index.search("conversaton remove", 2);
        assert_eq!(raw.total, 2);
        assert_eq!(names(&catalog, &raw)[0], "file_remove");

        // The semantic pass reads the character overlap between
        // "conversaton" and "conversation" and promotes the intended tool,
        // while preserving the positive-match count and the caller's bound.
        let reranked = index.search_reranked("conversaton remove", 2);
        assert_eq!(reranked.total, 2);
        assert_eq!(reranked.matches.len(), 2);
        assert_eq!(names(&catalog, &reranked)[0], "conversation_delete");
        assert_eq!(
            names(&catalog, &index.search_reranked("conversaton remove", 1)),
            vec!["conversation_delete"]
        );
    }

    #[test]
    fn semantic_rerank_handles_wide_text_and_stays_deterministic() {
        let catalog = vec![
            tool("conversation_delete", "删除一个会话以及所有消息"),
            tool("file_delete", "删除一个本地文件"),
        ];
        let index = ToolSearchIndex::build(&catalog);
        let reranked = index.search_reranked("删除会话", 1);
        assert_eq!(names(&catalog, &reranked), vec!["conversation_delete"]);

        // Two byte-identical entries tie on both signals; declaration order
        // decides, so repeated projections are stable.
        let tied = vec![
            tool("remove", "Remove a conversation"),
            tool("remove", "Remove a conversation"),
        ];
        let tied_index = ToolSearchIndex::build(&tied);
        assert_eq!(
            names(&tied, &tied_index.search_reranked("remove conversation", 1)),
            vec!["remove"]
        );
        assert_eq!(
            tied_index.search_reranked("remove conversation", 1).matches[0].index,
            0
        );
        assert!(index.search_reranked("", 2).matches.is_empty());
    }
}
