use super::*;
use crate::backup::{Environment, Kind};
use uuid::Uuid;

fn fixture() -> (SecretKey, Manifest, Vec<u8>, Vec<u8>) {
    let key = SecretKey::generate().unwrap();
    let batch = Batch {
        environment: Environment::Test,
        dataset: Uuid::new_v4(),
        id: Uuid::new_v4(),
        kind: Kind::Full,
        created_ms: 1773000123456,
    };
    let inv = Inventory {
        schema: 26,
        records: 13,
        first_ms: None,
        last_ms: None,
        range: None,
    };
    let mut src = vec![0; BLOCK * 3 + 137];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut src).unwrap();
    let mut out = vec![];
    let manifest = seal(&key, batch, inv, &src[..], &mut out, src.len() as u64).unwrap();
    (key, manifest, out, src)
}

#[test]
fn only_the_requested_authenticated_manifest_can_start_restore() {
    let (key, m, bytes, src) = fixture();
    let mut file = m.serialize(&key).unwrap();
    let limit = m.plain_bytes;
    let proof = Manifest::parse(&key, &file, m.batch, limit).unwrap();
    let mut result = vec![];
    open(&key, &proof, &bytes[..], &mut result).unwrap();
    assert_eq!(result, src);
    for wrong in [
        Batch {
            environment: Environment::Production,
            ..m.batch
        },
        Batch {
            id: Uuid::new_v4(),
            ..m.batch
        },
        Batch {
            dataset: Uuid::new_v4(),
            ..m.batch
        },
        Batch {
            kind: Kind::Metering,
            ..m.batch
        },
        Batch {
            created_ms: m.batch.created_ms + 1,
            ..m.batch
        },
    ] {
        assert_eq!(
            Manifest::parse(&key, &file, wrong, limit),
            Err(Error::Integrity)
        );
    }
    assert_eq!(
        Manifest::parse(&key, &file, m.batch, limit - 1),
        Err(Error::Limit)
    );
    let other = SecretKey::generate().unwrap();
    assert_eq!(
        Manifest::parse(&other, &file, m.batch, limit),
        Err(Error::Integrity)
    );
    file[15] ^= 1;
    assert_eq!(
        Manifest::parse(&key, &file, m.batch, limit),
        Err(Error::Integrity)
    );
}

#[test]
fn reject_truncation_tampering_reordering_trailing_data_and_wrong_decoded_size() {
    let (key, m, bytes, _) = fixture();
    let fail = |b: &[u8]| assert!(open(&key, &m, b, std::io::sink()).is_err());
    for i in [0, 1, 20, 32, 36, BLOCK, bytes.len() - 37, bytes.len() - 1] {
        fail(&bytes[..i]);
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        fail(&bad);
    }
    let mut more = bytes.clone();
    more.push(0);
    fail(&more);
    let mut reordered = bytes.clone();
    let len = u32::from_be_bytes(bytes[32..36].try_into().unwrap()) as usize;
    let pos = 36 + len;
    let next = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    reordered[32..pos + 4 + next].rotate_left(4 + len);
    fail(&reordered);
    for bad in [
        Manifest {
            plain_bytes: 1,
            ..m
        },
        Manifest {
            plain_bytes: m.plain_bytes + 1,
            ..m
        },
        Manifest {
            plain_sha256: [0; 32],
            ..m
        },
        Manifest {
            stored_sha256: [0; 32],
            ..m
        },
        Manifest {
            batch: Batch {
                id: Uuid::new_v4(),
                ..m.batch
            },
            ..m
        },
    ] {
        let mut file = vec![];
        assert!(open(&key, &bad, &bytes[..], &mut file).is_err());
        assert!(file.len() as u64 <= bad.plain_bytes);
    }
}
