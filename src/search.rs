//! Local tool-description retrieval for `tools/search`.
//!
//! The index is built once from the served catalog and scored with Okapi
//! BM25 over each entry's name, description/title and the declared input
//! schema's property names and prose. It is generic catalog machinery: it
//! reads only the `name`/`description`/`inputSchema` fields the MCP catalog
//! already defines and knows nothing about what any tool means.
//!
//! The point is cold-start economy: a caller asks in natural language,
//! receives only the tools that can satisfy the intent — complete catalog
//! entries, callable as-is — and never has to place the whole union catalog
//! in its context first.

use serde_json::Value;
use std::collections::HashMap;

/// Results returned when the caller does not ask for a bound.
pub const DEFAULT_SEARCH_LIMIT: usize = 10;
/// Upper bound on `limit`; a caller cannot ask for more than this per query.
pub const MAX_SEARCH_LIMIT: usize = 100;
/// Upper bound on the query text; a longer intent string is refused rather
/// than truncated, so a typo cannot silently change retrieval.
pub const MAX_SEARCH_QUERY_BYTES: usize = 1024;

const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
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

/// One scored catalog row, identified by its declaration index.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolMatch {
    pub index: usize,
    pub score: f64,
}

/// The ranked matches for one query plus the number of catalog rows that
/// matched at all, before `limit` truncation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchResults {
    pub total: usize,
    pub matches: Vec<ToolMatch>,
}

/// The immutable BM25 index over one served catalog.
pub struct ToolSearchIndex {
    documents: Vec<Document>,
    idf: HashMap<String, f64>,
    average_length: f64,
}

struct Document {
    frequencies: HashMap<String, u32>,
    length: u32,
}

impl ToolSearchIndex {
    /// Build the index from catalog entries in declaration order. Entry
    /// fields are read defensively: a malformed or missing description just
    /// contributes no terms rather than failing the service.
    pub fn build(catalog: &[Value]) -> Self {
        let documents: Vec<Document> = catalog.iter().map(document).collect();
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
    /// deterministic tie-break. `total` counts every positively-scored row,
    /// so a caller can tell "two relevant tools" from "top two of twenty".
    pub fn search(&self, query: &str, limit: usize) -> SearchResults {
        let mut terms = query_terms(query);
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
                    matches.push(ToolMatch { index, score });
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
}

impl Default for ToolSearchIndex {
    fn default() -> Self {
        Self::build(&[])
    }
}

fn document(entry: &Value) -> Document {
    let mut frequencies = HashMap::new();
    let mut length = 0_u32;
    if let Some(name) = entry.get("name").and_then(Value::as_str) {
        add_text(&mut frequencies, &mut length, name, NAME_WEIGHT);
    }
    if let Some(title) = entry.get("title").and_then(Value::as_str) {
        add_text(&mut frequencies, &mut length, title, DESCRIPTION_WEIGHT);
    }
    if let Some(description) = entry.get("description").and_then(Value::as_str) {
        add_text(
            &mut frequencies,
            &mut length,
            description,
            DESCRIPTION_WEIGHT,
        );
    }
    if let Some(schema) = entry.get("inputSchema") {
        let mut terms = Vec::new();
        collect_schema_terms(schema, &mut terms);
        add_terms(&mut frequencies, &mut length, terms, SCHEMA_WEIGHT);
    }
    Document {
        frequencies,
        length,
    }
}

fn add_text(frequencies: &mut HashMap<String, u32>, length: &mut u32, text: &str, weight: u32) {
    add_terms(frequencies, length, tokenize(text), weight);
}

fn add_terms(
    frequencies: &mut HashMap<String, u32>,
    length: &mut u32,
    terms: Vec<String>,
    weight: u32,
) {
    for term in terms {
        if is_stopword(&term) {
            continue;
        }
        *frequencies.entry(term).or_default() += weight;
        *length += weight;
    }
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

fn query_terms(query: &str) -> Vec<String> {
    tokenize(query)
        .into_iter()
        .filter(|term| !is_stopword(term))
        .collect()
}

fn is_stopword(term: &str) -> bool {
    STOPWORDS.contains(&term)
}

/// Split text into lowercase retrieval terms.
///
/// ASCII runs become words (split on `snake_case`, camelCase and
/// letter/digit boundaries), so `subagent_delegate` is searchable as
/// `mesh`, `subagent`, `delegate`. Non-ASCII runs — CJK text above all —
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
        assert!(query_terms("the and of").is_empty());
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
}
