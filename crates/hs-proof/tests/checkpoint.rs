//! Signed checkpoints, and proofs that cannot be bent.

use hs_proof::checkpoint::{CHECKPOINT_LEN, Checkpoint, Signer, SignerPublic, branch_of};
use hs_proof::{Change, Proof, Shard, key_of};

#[test]
fn checkpoints_verify_only_as_signed() {
    let signer = Signer::from_seed(&[7; 32]);
    let public = SignerPublic::from_bytes(signer.public().as_bytes()).unwrap();
    assert_eq!(public.fingerprint(), signer.public().fingerprint());
    let mut branch = Shard::new();
    branch
        .write([Change::Set(key_of(b"bed temperature"), b"60".to_vec())])
        .unwrap();
    let checkpoint = Checkpoint {
        writer: [1; 32],
        branch: branch_of(b"status"),
        version: 41,
        time: 1_766_160_000_000,
        count: branch.len() as u64,
        root: branch.root().hash(),
    };
    let bytes = signer.sign(&checkpoint);
    assert_eq!(bytes.len(), CHECKPOINT_LEN);
    assert_eq!(Checkpoint::verify(&bytes, &public), Some(checkpoint));
    assert_eq!(Checkpoint::read(&bytes), Some(checkpoint));

    let other = Signer::from_seed(&[8; 32]).public();
    assert_eq!(Checkpoint::verify(&bytes, &other), None);
    for at in [0, 40, 70, 100, 200, CHECKPOINT_LEN - 1] {
        let mut bent = bytes.clone();
        bent[at] ^= 1;
        assert_eq!(Checkpoint::verify(&bent, &public), None, "byte {at}");
    }
}

#[test]
fn no_bent_proof_verifies() {
    let mut branch = Shard::new();
    branch
        .write((0..2000).map(|i| Change::Set(key_of(format!("{i}").as_bytes()), vec![i as u8])))
        .unwrap();
    let root = branch.root().hash();
    for i in [0usize, 17, 999, 1500] {
        let key = key_of(format!("{i}").as_bytes());
        let bytes = branch.prove(&key).unwrap().encode();
        assert!(
            Proof::decode(&bytes)
                .unwrap()
                .verify(&root, &key, Some(&[i as u8]))
        );
        for at in 0..bytes.len() {
            for flip in [1u8, 0x80] {
                let mut bent = bytes.clone();
                bent[at] ^= flip;
                if let Some(proof) = Proof::decode(&bent) {
                    assert!(!proof.verify(&root, &key, Some(&[i as u8])), "byte {at}");
                    assert!(!proof.verify(&root, &key, None), "byte {at}");
                }
            }
        }
        let absent = key_of(format!("absent {i}").as_bytes());
        let bytes = branch.prove(&absent).unwrap().encode();
        assert!(Proof::decode(&bytes).unwrap().verify(&root, &absent, None));
        for at in 0..bytes.len() {
            let mut bent = bytes.clone();
            bent[at] ^= 1;
            if let Some(proof) = Proof::decode(&bent) {
                for value in [None, Some(&[0u8][..]), Some(&[i as u8][..])] {
                    assert!(!proof.verify(&root, &absent, value), "byte {at}");
                }
            }
        }
    }
}
