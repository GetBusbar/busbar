// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE YAML-TREE GUARD: [`SecureYaml`], a [`yaml::Value`](crate::yaml::Value) that wipes every text,
//! byte string and map key it holds when it is dropped (or zeroized). A YAML tree built from an
//! operator's document (a source being edited, a typed section turned into a tree to read its keys)
//! lives in one while it is worked on; [`SecureYaml::wipe_yaml`] wipes a bare tree in place (a node
//! replaced or removed out of a guarded tree).
//!
//! The guard holds the tree; it adds no codec and no copy. A tree moved out with [`SecureYaml::take`]
//! leaves `null` behind and is the caller's to wipe.

#![forbid(unsafe_code)]

use std::fmt;
use std::ops::{Deref, DerefMut};

use zeroize::Zeroize;

use crate::yaml::Value;

/// A YAML tree wiped on drop (module docs).
pub struct SecureYaml(Value);

impl SecureYaml {
    /// Take custody of `value`.
    #[must_use]
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    /// The tree, moved out; `null` is left in the guard.
    pub fn take(&mut self) -> Value {
        std::mem::replace(&mut self.0, Value::Null)
    }

    /// Wipe every text, byte string and map key of `value` in place: texts and byte strings are
    /// zeroed (and emptied), maps are emptied with each key and value wiped.
    pub fn wipe_yaml(value: &mut Value) {
        match value {
            Value::Text(text) => text.zeroize(),
            Value::Bytes(bytes) => bytes.zeroize(),
            Value::Array(items) => items.iter_mut().for_each(Self::wipe_yaml),
            Value::Map(map) => {
                for (mut key, mut value) in std::mem::take(map) {
                    Self::wipe_yaml(&mut key);
                    Self::wipe_yaml(&mut value);
                }
            }
            Value::Tag(_, value) => Self::wipe_yaml(value),
            _ => {}
        }
    }
}

impl Deref for SecureYaml {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for SecureYaml {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl Zeroize for SecureYaml {
    fn zeroize(&mut self) {
        Self::wipe_yaml(&mut self.0);
    }
}

impl Drop for SecureYaml {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Clone for SecureYaml {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl fmt::Debug for SecureYaml {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecureYaml([REDACTED])")
    }
}

impl From<Value> for SecureYaml {
    fn from(value: Value) -> Self {
        Self(value)
    }
}
