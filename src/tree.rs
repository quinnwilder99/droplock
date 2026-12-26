//! The encrypted directory tree: names, sizes, times and which blob holds
//! each file's contents. It is kept in memory while a vault is open and saved
//! as a single authenticated file.

use crate::crypto::random;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub type NodeId = u64;
pub type BlobId = [u8; 16];
pub const ROOT: NodeId = 0;

pub const ATTR_READONLY: u32 = 0x1;
pub const ATTR_DIRECTORY: u32 = 0x10;
pub const ATTR_ARCHIVE: u32 = 0x20;
pub const ATTR_NORMAL: u32 = 0x80;
/// Read-only, hidden, system, archive, not-content-indexed.
const ATTR_KEPT: u32 = 0x1 | 0x2 | 0x4 | 0x20 | 0x2000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub attrs: u32,
    /// Windows FILETIME values.
    pub created: u64,
    pub modified: u64,
}

impl Meta {
    pub fn new(attrs: u32, created: u64, modified: u64) -> Self {
        Meta { attrs: attrs & ATTR_KEPT, created, modified }
    }
}

/// A named alternate data stream, such as the "downloaded from the internet"
/// mark that Windows puts on files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stream {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileData {
    pub blob: BlobId,
    pub size: u64,
    /// Bytes that were really written. Anything between here and `size` reads
    /// as zeros. Being authenticated, it also makes truncation detectable.
    pub valid: u64,
    pub streams: Vec<Stream>,
}

impl FileData {
    pub fn empty() -> Self {
        FileData { blob: random(), size: 0, valid: 0, streams: Vec::new() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Kind {
    Dir(BTreeMap<String, NodeId>),
    File(FileData),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    pub name: String,
    pub parent: NodeId,
    pub meta: Meta,
    pub kind: Kind,
}

impl Node {
    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir(_))
    }
    pub fn file(&self) -> Option<&FileData> {
        if let Kind::File(f) = &self.kind { Some(f) } else { None }
    }
    pub fn file_mut(&mut self) -> Option<&mut FileData> {
        if let Kind::File(f) = &mut self.kind { Some(f) } else { None }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tree {
    next: NodeId,
    nodes: HashMap<NodeId, Node>,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlUpcaseUnicodeChar(c: u16) -> u16;
}

/// Folds case exactly like NTFS does, so two names that are distinct on disk
/// never collide in the vault.
pub fn fold(name: &str) -> String {
    // SAFETY: a pure table lookup with no preconditions.
    let up: Vec<u16> = name.encode_utf16().map(|c| unsafe { RtlUpcaseUnicodeChar(c) }).collect();
    String::from_utf16_lossy(&up)
}

/// Names come from the index, and a vault may have been made by someone else.
/// A name like `..\x` must never reach the real file system.
pub fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.encode_utf16().count() <= 255
        && !name.chars().any(|c| c < ' ' || "\\/:*?\"<>|".contains(c))
}

impl Default for Tree {
    fn default() -> Self {
        let root = Node {
            name: String::new(),
            parent: ROOT,
            meta: Meta::default(),
            kind: Kind::Dir(BTreeMap::new()),
        };
        Tree { next: 1, nodes: HashMap::from([(ROOT, root)]) }
    }
}

impl Tree {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let tree: Tree =
            postcard::from_bytes(bytes).map_err(|_| Error::Damaged("the index is unreadable".into()))?;
        tree.validate()?;
        Ok(tree)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("the index always serializes")
    }

    fn validate(&self) -> Result<()> {
        let bad = |what: &str| Err(Error::Damaged(format!("the index {what}")));
        if !self.nodes.get(&ROOT).is_some_and(Node::is_dir) {
            return bad("has no root");
        }
        let mut seen = HashSet::from([ROOT]);
        let mut blobs = HashSet::new();
        let mut total = 0u64;
        if self.next > NodeId::MAX / 2 {
            return bad("is inconsistent");
        }
        let mut stack = vec![ROOT];
        while let Some(id) = stack.pop() {
            match &self.nodes[&id].kind {
                Kind::Dir(children) => {
                    for (key, child) in children {
                        let Some(node) = self.nodes.get(child) else {
                            return bad("refers to a missing entry");
                        };
                        if node.parent != id || !seen.insert(*child) || *child >= self.next {
                            return bad("is inconsistent");
                        }
                        if !is_safe_name(&node.name) || fold(&node.name) != *key {
                            return bad("contains an unsafe name");
                        }
                        stack.push(*child);
                    }
                }
                Kind::File(f) => {
                    let streams_ok = f.streams.iter().all(|s| is_safe_name(&s.name));
                    // No disk holds more, and sums must not overflow.
                    total = total.saturating_add(f.size);
                    if total > i64::MAX as u64 / 2 || f.valid > f.size || !blobs.insert(f.blob) || !streams_ok {
                        return bad("has an invalid file entry");
                    }
                }
            }
        }
        if seen.len() != self.nodes.len() {
            return bad("has unreachable entries");
        }
        Ok(())
    }

    pub fn get(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(&id)
    }

    pub fn get_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.nodes.get_mut(&id)
    }

    pub fn children(&self, id: NodeId) -> Option<&BTreeMap<String, NodeId>> {
        match &self.nodes.get(&id)?.kind {
            Kind::Dir(c) => Some(c),
            Kind::File(_) => None,
        }
    }

    pub fn child(&self, dir: NodeId, name: &str) -> Option<NodeId> {
        self.children(dir)?.get(&fold(name)).copied()
    }

    /// Finds a node by path components relative to the root.
    pub fn find<'a>(&self, parts: impl IntoIterator<Item = &'a str>) -> Option<NodeId> {
        parts.into_iter().try_fold(ROOT, |dir, name| self.child(dir, name))
    }

    /// Path components from the root down to `id`.
    pub fn path(&self, mut id: NodeId) -> Vec<&str> {
        let mut parts = Vec::new();
        while id != ROOT {
            let node = &self.nodes[&id];
            parts.push(node.name.as_str());
            id = node.parent;
        }
        parts.reverse();
        parts
    }

    /// Adds an entry. Returns `None` if the name is taken or unsafe, or if
    /// `parent` is not a directory.
    pub fn insert(&mut self, parent: NodeId, name: &str, meta: Meta, kind: Kind) -> Option<NodeId> {
        if !is_safe_name(name) || self.children(parent)?.contains_key(&fold(name)) {
            return None;
        }
        let id = self.next;
        self.next += 1;
        self.nodes.insert(id, Node { name: name.to_owned(), parent, meta, kind });
        self.children_mut(parent).insert(fold(name), id);
        Some(id)
    }

    /// Removes a file or an empty directory.
    pub fn remove(&mut self, id: NodeId) -> Option<Node> {
        if id == ROOT || self.children(id).is_some_and(|c| !c.is_empty()) {
            return None;
        }
        let node = self.nodes.remove(&id)?;
        self.children_mut(node.parent).remove(&fold(&node.name));
        Some(node)
    }

    /// Moves or renames an entry. The target name must be free, unless it is
    /// the entry itself being renamed to a different case.
    pub fn rename(&mut self, id: NodeId, new_parent: NodeId, new_name: &str) -> bool {
        let taken = self.child(new_parent, new_name).is_some_and(|other| other != id);
        if id == ROOT
            || taken
            || !is_safe_name(new_name)
            || self.children(new_parent).is_none()
            || self.is_inside(new_parent, id)
        {
            return false;
        }
        let Some(node) = self.nodes.get_mut(&id) else { return false };
        let (old_parent, old_key) = (node.parent, fold(&node.name));
        node.parent = new_parent;
        node.name = new_name.to_owned();
        self.children_mut(old_parent).remove(&old_key);
        self.children_mut(new_parent).insert(fold(new_name), id);
        true
    }

    /// True if `id` is `ancestor` or lies below it.
    fn is_inside(&self, mut id: NodeId, ancestor: NodeId) -> bool {
        loop {
            if id == ancestor {
                return true;
            }
            if id == ROOT {
                return false;
            }
            id = self.nodes[&id].parent;
        }
    }

    fn children_mut(&mut self, dir: NodeId) -> &mut BTreeMap<String, NodeId> {
        match self.nodes.get_mut(&dir).map(|n| &mut n.kind) {
            Some(Kind::Dir(c)) => c,
            _ => unreachable!("callers check that the parent is a directory"),
        }
    }

    /// Every directory except the root, parents before their children.
    pub fn dirs(&self) -> Vec<NodeId> {
        let mut out = vec![ROOT];
        let mut i = 0;
        while i < out.len() {
            let children = self.children(out[i]).into_iter().flat_map(|c| c.values());
            out.extend(children.copied().filter(|c| self.nodes[c].is_dir()));
            i += 1;
        }
        out.remove(0);
        out
    }

    pub fn files(&self) -> impl Iterator<Item = (NodeId, &Node, &FileData)> {
        self.nodes.iter().filter_map(|(id, n)| Some((*id, n, n.file()?)))
    }

    /// Number of files and their total size.
    pub fn totals(&self) -> (u64, u64) {
        self.files().fold((0, 0), |(n, b), (_, _, f)| (n + 1, b + f.size))
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.len() == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> Kind {
        Kind::Dir(BTreeMap::new())
    }

    #[test]
    fn names_ignore_case_like_ntfs() {
        let mut t = Tree::default();
        let m = Meta::default();
        let a = t.insert(ROOT, "Straße", m, dir()).unwrap();
        assert_eq!(t.child(ROOT, "straße"), Some(a));
        assert!(t.insert(ROOT, "STRAßE", m, dir()).is_none());
        // These are different names on NTFS and must stay different here.
        assert!(t.insert(ROOT, "strasse", m, dir()).is_some());
        assert!(t.insert(ROOT, "ı", m, dir()).is_some());
        assert!(t.insert(ROOT, "i", m, dir()).is_some());
    }

    #[test]
    fn rename_rules() {
        let mut t = Tree::default();
        let m = Meta::default();
        let a = t.insert(ROOT, "a", m, dir()).unwrap();
        let b = t.insert(a, "b", m, dir()).unwrap();
        let f = t.insert(b, "f", m, Kind::File(FileData::empty())).unwrap();
        assert!(!t.rename(a, b, "loop"), "a directory cannot move into itself");
        assert!(t.rename(f, b, "F"), "changing only the case is allowed");
        assert_eq!(t.path(f), ["a", "b", "F"]);
        assert!(t.rename(f, ROOT, "g"));
        assert!(!t.rename(b, ROOT, "G"), "the target name is taken");
        assert!(t.remove(a).is_none(), "a is not empty");
        assert!(t.remove(b).is_some() && t.remove(a).is_some());
        assert!(Tree::from_bytes(&t.to_bytes()).is_ok());
    }

    #[test]
    fn hostile_index_is_rejected() {
        for name in ["..", "a\\b", "a/b", "c:", "", "x\0"] {
            let mut t = Tree::default();
            let id = t.insert(ROOT, "ok", Meta::default(), dir()).unwrap();
            t.nodes.get_mut(&id).unwrap().name = name.into();
            t.children_mut(ROOT).clear();
            t.children_mut(ROOT).insert(fold(name), id);
            assert!(Tree::from_bytes(&t.to_bytes()).is_err(), "{name:?} was accepted");
        }
        // A directory cycle that is cut off from the root.
        let mut t = Tree::default();
        let a = t.insert(ROOT, "a", Meta::default(), dir()).unwrap();
        t.children_mut(ROOT).clear();
        t.children_mut(a).insert("A".into(), a);
        t.nodes.get_mut(&a).unwrap().parent = a;
        assert!(Tree::from_bytes(&t.to_bytes()).is_err());
    }
}
