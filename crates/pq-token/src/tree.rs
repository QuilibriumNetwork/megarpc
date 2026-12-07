//! The issuance tree: a fixed-depth Merkle tree of token leaves, its empty positions holding the
//! digest of an empty subtree.

use serde::{Deserialize, Serialize};

use crate::hash::{Digest, compress};
use crate::{Error, Result};

/// The tree's depth: up to 2^20 tokens per issuance epoch.
pub const TREE_DEPTH: usize = 20;
/// Leaves a tree holds.
pub const TREE_CAPACITY: usize = 1 << TREE_DEPTH;

/// A leaf's siblings from the bottom up, and its position (whose bits say, level by level,
/// whether the path's node is a right child).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Path {
    pub index: u32,
    pub siblings: Vec<Digest>,
}

impl Path {
    /// The root this path leads to from `leaf`.
    pub fn root_from(&self, leaf: &Digest) -> Result<Digest> {
        if self.siblings.len() != TREE_DEPTH || self.index as usize >= TREE_CAPACITY {
            return Err(Error::Malformed("a path has one sibling per level and an index inside the tree"));
        }
        let mut node = *leaf;
        for (level, sibling) in self.siblings.iter().enumerate() {
            node = if (self.index >> level) & 1 == 1 { compress(sibling, &node) } else { compress(&node, sibling) };
        }
        Ok(node)
    }
}

fn empty_subtrees() -> Vec<Digest> {
    let mut out = vec![Digest::default()];
    for level in 0..TREE_DEPTH {
        let below = out[level];
        out.push(compress(&below, &below));
    }
    out
}

/// An append-only tree, every level kept so paths and the root are immediate.
#[derive(Clone, Debug)]
pub struct Tree {
    /// levels[0] are the leaves; levels[TREE_DEPTH] the root (once anything is in).
    levels: Vec<Vec<Digest>>,
    empty: Vec<Digest>,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Self {
        Self { levels: vec![Vec::new(); TREE_DEPTH + 1], empty: empty_subtrees() }
    }

    /// A tree of `leaves`, in order.
    pub fn from_leaves(leaves: impl IntoIterator<Item = Digest>) -> Result<Self> {
        let mut tree = Self::new();
        for leaf in leaves {
            tree.push(leaf)?;
        }
        Ok(tree)
    }

    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    /// Appends `leaf`, returning its index.
    pub fn push(&mut self, leaf: Digest) -> Result<u32> {
        let index = self.len();
        if index >= TREE_CAPACITY {
            return Err(Error::TreeFull);
        }
        self.levels[0].push(leaf);
        let mut i = index;
        for level in 0..TREE_DEPTH {
            let parent = i / 2;
            let left = self.node(level, 2 * parent);
            let right = self.node(level, 2 * parent + 1);
            let node = compress(&left, &right);
            let row = &mut self.levels[level + 1];
            if parent < row.len() {
                row[parent] = node;
            } else {
                row.push(node);
            }
            i = parent;
        }
        Ok(index as u32)
    }

    fn node(&self, level: usize, i: usize) -> Digest {
        self.levels[level].get(i).copied().unwrap_or(self.empty[level])
    }

    pub fn root(&self) -> Digest {
        self.levels[TREE_DEPTH].first().copied().unwrap_or(self.empty[TREE_DEPTH])
    }

    pub fn leaf(&self, index: u32) -> Option<Digest> {
        self.levels[0].get(index as usize).copied()
    }

    /// The path to leaf `index`.
    pub fn path(&self, index: u32) -> Result<Path> {
        if index as usize >= self.len() {
            return Err(Error::Malformed("no such leaf"));
        }
        let siblings = (0..TREE_DEPTH).map(|level| self.node(level, ((index as usize) >> level) ^ 1)).collect();
        Ok(Path { index, siblings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_lead_to_the_root_and_appends_change_it() {
        let leaves: Vec<Digest> = (1..=37u32).map(|i| Digest([i, 0, 0, 0, 0, 0, 0, i])).collect();
        let mut tree = Tree::from_leaves(leaves.clone()).unwrap();
        let root = tree.root();
        for (i, leaf) in leaves.iter().enumerate() {
            let path = tree.path(i as u32).unwrap();
            assert_eq!(path.root_from(leaf).unwrap(), root, "leaf {i}");
            assert_ne!(path.root_from(&Digest([9; 8])).unwrap(), root);
        }
        tree.push(Digest([99; 8])).unwrap();
        assert_ne!(tree.root(), root);
        assert!(tree.path(38).is_err());
        assert_eq!(Tree::new().root(), empty_subtrees()[TREE_DEPTH]);
    }
}
