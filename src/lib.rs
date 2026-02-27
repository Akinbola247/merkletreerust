use sha2::{Digest, Sha256};
use ark_bn254::Fr;
use ark_ff::Zero;
use ark_ff::PrimeField;
use ark_ff::BigInteger;

pub type Hash = [u8; 32];


/// Returns true iff `n` is a non-zero power of two.
fn is_power_of_two(n: usize) -> bool {
    n > 0 && (n & (n - 1)) == 0
}

fn hash_leaf(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Map a 32-byte digest into the BN-254 scalar field (reduction mod p).
fn hash_to_field(h: &Hash) -> Fr {
    Fr::from_be_bytes_mod_order(h)
}

/// Convert an `Fr` element back to a 32-byte big-endian representation so we /// can feed it into SHA-256 when hashing pairs of field elements.
fn field_to_bytes(f: &Fr) -> Hash {
    let bytes = f.into_bigint().to_bytes_be();
    // `into_bigint().to_bytes_be()` returns exactly 32 bytes for BN-254 Fr
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[32 - len..].copy_from_slice(&bytes[..len]);
    out
}

/// Hash two field elements together (used when re-computing parent nodes).
fn hash_pair_fr(left: &Fr, right: &Fr) -> Fr {
    hash_to_field(&hash_pair(&field_to_bytes(left), &field_to_bytes(right)))
}



/// A Merkle proof: a list of sibling hashes from leaf to root together with /// the position bits (0 = sibling is on the right, 1 = sibling is on the left).
#[derive(Debug, Clone)]
pub struct MerkleProof {
    /// Sibling node at each level, from leaf-level up to (but not including) root.
    pub siblings: Vec<Fr>,
    /// For each level, `true` means the *current* node is the *right* child /// (so the sibling is to the left).
    pub path_indices: Vec<bool>,
    /// The leaf value that was proven.
    pub leaf: Fr,
    /// Index of the proven leaf.
    pub leaf_index: usize,
    /// The root at the time the proof was generated.
    pub root: Fr,
}


pub struct MerkleTree {
    /// All tree layers; `layers[0]` are leaves.
    pub layers: Vec<Vec<Fr>>,
    /// How many leaves have been filled via `add_entry`.
    next_index: usize,
}

impl MerkleTree {
   
    /// `capacity` **must** be a non-zero power of two.
    pub fn new(capacity: usize) -> Result<Self, String> {
        if !is_power_of_two(capacity) {
            return Err(format!(
                "capacity must be a power of two, got {}",
                capacity
            ));
        }

        let mut layers: Vec<Vec<Fr>> = Vec::new();

        // Layer 0: all empty leaves.
        layers.push(vec![Fr::zero(); capacity]);

        // Build every internal layer up to the root.
        let mut current_len = capacity;
        while current_len > 1 {
            current_len /= 2;
            let prev = layers.last().unwrap();
            let layer: Vec<Fr> = (0..current_len)
                .map(|i| hash_pair_fr(&prev[2 * i], &prev[2 * i + 1]))
                .collect();
            layers.push(layer);
        }

        Ok(Self {
            layers,
            next_index: 0,
        })
    }


    /// Return the current root as a field element.
    pub fn root(&self) -> Fr {
        self.layers.last().unwrap()[0]
    }

    /// Return the current root as a 32-byte big-endian digest.
    pub fn root_hash(&self) -> Hash {
        field_to_bytes(&self.root())
    }

    /// Number of leaf slots.
    pub fn capacity(&self) -> usize {
        self.layers[0].len()
    }

    /// Number of leaves that have been set via `add_entry`.
    pub fn len(&self) -> usize {
        self.next_index
    }

    pub fn is_empty(&self) -> bool {
        self.next_index == 0
    }

    
    pub fn add_entry(&mut self, data: &[u8]) -> Result<Fr, String> {
        if self.next_index >= self.capacity() {
            return Err(format!(
                "tree is full ({} leaves used)",
                self.capacity()
            ));
        }
        let idx = self.next_index;
        self.next_index += 1;
        self.update_node(data, idx)
    }


    pub fn update_node(&mut self, data: &[u8], idx: usize) -> Result<Fr, String> {
        if idx >= self.capacity() {
            return Err(format!(
                "index {} out of range (capacity {})",
                idx,
                self.capacity()
            ));
        }

        // Hash the raw bytes into a leaf field element.
        let leaf_fr = hash_to_field(&hash_leaf(data));
        self.layers[0][idx] = leaf_fr;

        // Walk up, recomputing each parent.
        let mut current_idx = idx;
        for layer in 1..self.layers.len() {
            let parent_idx = current_idx / 2;
            let left_idx = parent_idx * 2;
            let right_idx = left_idx + 1;
            let left = self.layers[layer - 1][left_idx];
            let right = self.layers[layer - 1][right_idx];
            self.layers[layer][parent_idx] = hash_pair_fr(&left, &right);
            current_idx = parent_idx;
        }

        Ok(self.root())
    }


    /// Generate a Merkle proof for the leaf at `idx`.
    pub fn get_proof(&self, idx: usize) -> Result<MerkleProof, String> {
        if idx >= self.capacity() {
            return Err(format!(
                "index {} out of range (capacity {})",
                idx,
                self.capacity()
            ));
        }

        let mut siblings = Vec::new();
        let mut path_indices = Vec::new();
        let mut current_idx = idx;

        // Collect sibling at each level (all levels except the root level).
        for layer in 0..self.layers.len() - 1 {
            let is_right_child = current_idx % 2 == 1;
            let sibling_idx = if is_right_child {
                current_idx - 1
            } else {
                current_idx + 1
            };

            siblings.push(self.layers[layer][sibling_idx]);
            path_indices.push(is_right_child);
            current_idx /= 2;
        }

        Ok(MerkleProof {
            siblings,
            path_indices,
            leaf: self.layers[0][idx],
            leaf_index: idx,
            root: self.root(),
        })
    }

    
    pub fn verify_proof(proof: &MerkleProof, expected_root: Option<Fr>) -> bool {
        let mut current = proof.leaf;

        for (sibling, &is_right_child) in
            proof.siblings.iter().zip(proof.path_indices.iter())
        {
            current = if is_right_child {
                // current node is the right child → sibling is left
                hash_pair_fr(sibling, &current)
            } else {
                // current node is the left child → sibling is right
                hash_pair_fr(&current, sibling)
            };
        }

        let root = expected_root.unwrap_or(proof.root);
        current == root
    }

    pub fn verify_membership(&self, data: &[u8], idx: usize) -> Result<bool, String> {
        let proof = self.get_proof(idx)?;
        let leaf_fr = hash_to_field(&hash_leaf(data));
        // The stored leaf must match what we'd compute from `data`.
        if proof.leaf != leaf_fr {
            return Ok(false);
        }
        Ok(Self::verify_proof(&proof, Some(self.root())))
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_power_of_two_check() {
        assert!(MerkleTree::new(4).is_ok());
        assert!(MerkleTree::new(3).is_err());
        assert!(MerkleTree::new(0).is_err());
    }

    #[test]
    fn test_root_changes_on_insert() {
        let mut tree = MerkleTree::new(4).unwrap();
        let root_before = tree.root();
        tree.add_entry(b"hello").unwrap();
        assert_ne!(tree.root(), root_before);
    }

    #[test]
    fn test_proof_verify_positive() {
        let mut tree = MerkleTree::new(4).unwrap();
        tree.add_entry(b"alice").unwrap();
        tree.add_entry(b"bob").unwrap();
        tree.add_entry(b"carol").unwrap();
        tree.add_entry(b"dave").unwrap();

        for idx in 0..4 {
            let proof = tree.get_proof(idx).unwrap();
            assert!(MerkleTree::verify_proof(&proof, Some(tree.root())));
        }
    }

    #[test]
    fn test_membership_verification() {
        let mut tree = MerkleTree::new(4).unwrap();
        tree.add_entry(b"foo").unwrap();
        tree.add_entry(b"bar").unwrap();

        assert!(tree.verify_membership(b"foo", 0).unwrap());
        assert!(tree.verify_membership(b"bar", 1).unwrap());
        // Wrong data at a slot → should fail.
        assert!(!tree.verify_membership(b"baz", 0).unwrap());
    }

    #[test]
    fn test_update_node() {
        let mut tree = MerkleTree::new(4).unwrap();
        tree.add_entry(b"original").unwrap();
        let root_after_insert = tree.root();

        tree.update_node(b"updated", 0).unwrap();
        let root_after_update = tree.root();
        assert_ne!(root_after_insert, root_after_update);

       
        let proof = tree.get_proof(0).unwrap();
        assert!(MerkleTree::verify_proof(&proof, Some(tree.root())));
    }

    #[test]
    fn test_tree_full_error() {
        let mut tree = MerkleTree::new(2).unwrap();
        tree.add_entry(b"a").unwrap();
        tree.add_entry(b"b").unwrap();
        assert!(tree.add_entry(b"c").is_err());
    }

    #[test]
    fn test_large_tree() {
        let mut tree = MerkleTree::new(64).unwrap();
        for i in 0u64..64 {
            tree.add_entry(&i.to_le_bytes()).unwrap();
        }

        for i in 0u64..64 {
            assert!(tree.verify_membership(&i.to_le_bytes(), i as usize).unwrap());
        }
    }
}