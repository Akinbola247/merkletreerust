use merkleexercise::MerkleTree;

fn print_section(title: &str) {
    println!("\n{}", "─".repeat(60));
    println!("  {}", title);
    println!("{}", "─".repeat(60));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    print_section("1. Tree Construction");   
    let mut tree = MerkleTree::new(8).expect("power-of-two capacity");
    println!("[OK] Created tree with capacity={}", tree.capacity());
    println!("[OK] Empty root (all-zero leaves): {}", hex(&tree.root_hash()));

    print_section("2. Sequential Insertion (add_entry)");

    let entries: &[&[u8]] = &[
        b"kenny", b"uche", b"marvy", b"gbemiga",
        b"godswill",   b"sandra", b"anu", b"ogazboiz",
    ];

    for (i, data) in entries.iter().enumerate() {
        let root = tree.add_entry(data).unwrap();
        println!(
            "[ADD #{}] data={:<8}  new root: {}…",
            i,
            String::from_utf8_lossy(data),
            hex(&root.into_bigint_bytes())[..16].to_string()
        );
    }
    println!("[OK] Final root: {}", hex(&tree.root_hash()));
    println!("[OK] Leaves used: {}/{}", tree.len(), tree.capacity());

    
    print_section("3. Tree-Full Guard");
    let err = tree.add_entry(b"overflow").unwrap_err();
    println!("[EXPECTED ERR] {}", err);

    
    print_section("4. Proof Generation & Verification");

    for idx in [0usize, 3, 7] {
        let proof = tree.get_proof(idx).unwrap();
        let valid = MerkleTree::verify_proof(&proof, Some(tree.root()));
        println!(
            "[PROOF idx={}] leaf={}…  siblings={}  valid={}",
            idx,
            hex(&proof.leaf.into_bigint_bytes())[..12].to_string(),
            proof.siblings.len(),
            valid
        );
        assert!(valid, "proof at idx={} should be valid", idx);
    }

    print_section("5. Membership Verification");

    let checks: &[(&[u8], usize, bool)] = &[
        (b"kenny",  0, true),   // correct data, correct slot
        (b"gbemiga",   3, true),   // correct data, correct slot
        (b"ogazboiz",  7, true),   // last leaf
        (b"kenny",  1, false),  // right data, wrong slot
        (b"nobody", 0, false),  // data never inserted
    ];

    for (data, idx, expected) in checks {
        let result = tree.verify_membership(data, *idx).unwrap();
        println!(
            "verify_membership({:<8}, idx={}) = {} (expected {})",
            String::from_utf8_lossy(data),
            idx,
            result,
            expected
        );
        assert_eq!(result, *expected);
    }

    print_section("6. Leaf Update (update_node)");

    let root_before = tree.root_hash();
    println!("[BEFORE] root: {}", hex(&root_before));

    tree.update_node(b"kenny_v2", 0).unwrap();
    let root_after = tree.root_hash();
    println!("[AFTER ] root: {}", hex(&root_after));
    assert_ne!(root_before, root_after, "root must change after update");
    println!("[OK] Root changed after update");

    // Old value no longer verifies; new value does.
    assert!(!tree.verify_membership(b"kenny",    0).unwrap());
    assert!( tree.verify_membership(b"kenny_v2", 0).unwrap());
    println!("[OK] 'kenny'    at idx=0 → NOT a member (stale)");
    println!("[OK] 'kenny_v2' at idx=0 → IS  a member (updated)");

    // All other leaves still verify after the update.
    for (i, data) in entries.iter().enumerate().skip(1) {
        assert!(tree.verify_membership(data, i).unwrap());
    }
    println!("[OK] All other leaves still verify after update");

    
    print_section("7. Tamper Detection");

    let mut proof = tree.get_proof(2).unwrap();
    let valid_before = MerkleTree::verify_proof(&proof, Some(tree.root()));
    println!("[OK] Untampered proof for idx=2 verifies: {}", valid_before);
    assert!(valid_before);

    // Flip one bit in the first sibling.
    let original = proof.siblings[0];
    let mut raw = proof.siblings[0].into_bigint_bytes();
    raw[0] ^= 0xFF;
    proof.siblings[0] = ark_ff::PrimeField::from_be_bytes_mod_order(&raw);

    let valid_after = MerkleTree::verify_proof(&proof, Some(tree.root()));
    println!("[OK] Tampered  proof for idx=2 verifies: {}", valid_after);
    assert!(!valid_after, "tampered proof must not verify");
    proof.siblings[0] = original; // restore

   
    print_section("8. Large Tree (capacity=1024)");

    let mut big = MerkleTree::new(1024).unwrap();
    for i in 0u64..1024 {
        big.add_entry(&i.to_le_bytes()).unwrap();
    }
    println!("[OK] Inserted 1024 leaves");

    let mut failures = 0usize;
    for i in 0u64..1024 {
        if !big.verify_membership(&i.to_le_bytes(), i as usize).unwrap() {
            failures += 1;
        }
    }
    println!("[OK] Membership failures: {}/1024", failures);
    assert_eq!(failures, 0);

    println!("\n✓ All checks passed.\n");
}

// ── tiny helper so we can pretty-print Fr without importing ark internals ────
trait IntoBigintBytes {
    fn into_bigint_bytes(&self) -> [u8; 32];
}

impl IntoBigintBytes for ark_bn254::Fr {
    fn into_bigint_bytes(&self) -> [u8; 32] {
        use ark_ff::{BigInteger, PrimeField};
        let b = self.into_bigint().to_bytes_be();
        let mut out = [0u8; 32];
        let len = b.len().min(32);
        out[32 - len..].copy_from_slice(&b[..len]);
        out
    }
}