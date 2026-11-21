// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The words admitted hook images declare (`D_WORD`), judged generically.
//!
//! Core reserves no such word: every word is one some admitted hook image declares of itself, and
//! the catalog knows only which images declared it. A word declared by exactly one image resolves to
//! that image; a word declared by two or more images is ambiguous and refused, naming every
//! declarer, whatever the word is. A word no image declares is not a word.

use std::collections::BTreeMap;

#[cfg(test)]
#[path = "tests/no_reserved_words.rs"]
mod no_reserved_words;

/// Every word the admitted hook images declare, with the images that declare it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WordCatalog {
    owners: BTreeMap<Box<str>, Vec<Box<str>>>,
}

/// Why a word does not resolve to one hook image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WordRefusal {
    /// No admitted hook image declares the word.
    Undeclared { word: String },
    /// Two or more admitted hook images declare the word (sorted image identities).
    Several { word: String, images: Vec<String> },
}

impl std::fmt::Display for WordRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WordRefusal::Undeclared { word } => {
                write!(f, "no admitted hook image declares the word `{word}`")
            }
            WordRefusal::Several { word, images } => write!(
                f,
                "the word `{word}` is declared by several admitted hook images ({}); \
                 admit only one of them",
                images.join(", ")
            ),
        }
    }
}

impl std::error::Error for WordRefusal {}

impl WordCatalog {
    /// The catalog of `images`: each item is one admitted image's identity and the words it
    /// declares. An image naming a word twice counts once.
    pub fn from_images<'a, I, W>(images: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, W)>,
        W: IntoIterator<Item = &'a str>,
    {
        let mut owners: BTreeMap<Box<str>, Vec<Box<str>>> = BTreeMap::new();
        for (image, words) in images {
            for word in words {
                let declarers = owners.entry(Box::from(word)).or_default();
                if !declarers.iter().any(|known| &**known == image) {
                    declarers.push(Box::from(image));
                }
            }
        }
        for declarers in owners.values_mut() {
            declarers.sort();
        }
        WordCatalog { owners }
    }

    /// Every declared word, sorted, whether or not it is ambiguous.
    pub fn words(&self) -> impl Iterator<Item = &str> {
        self.owners.keys().map(|word| &**word)
    }

    /// Whether some admitted image declares `word`.
    #[must_use]
    pub fn declares(&self, word: &str) -> bool {
        self.owners.contains_key(word)
    }

    /// The one image that declares `word`.
    pub fn owner(&self, word: &str) -> Result<&str, WordRefusal> {
        match self.owners.get(word).map(Vec::as_slice) {
            None | Some([]) => Err(WordRefusal::Undeclared {
                word: word.to_owned(),
            }),
            Some([image]) => Ok(image),
            Some(images) => Err(WordRefusal::Several {
                word: word.to_owned(),
                images: images.iter().map(|image| image.to_string()).collect(),
            }),
        }
    }
}
