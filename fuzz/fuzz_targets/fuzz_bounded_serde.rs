#![no_main]

use libfuzzer_sys::fuzz_target;
use onix_ca_bao_core::{BoundedBTreeMap, BoundedStr, BoundedVec};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = serde_json::from_slice::<BoundedStr<64>>(data) {
        assert!(s.len() <= 64);
        let roundtrip = serde_json::to_vec(&s).expect("serialize BoundedStr");
        let decoded: BoundedStr<64> =
            serde_json::from_slice(&roundtrip).expect("roundtrip BoundedStr");
        assert_eq!(decoded, s);
    }

    if let Ok(v) = serde_json::from_slice::<BoundedVec<u32, 32>>(data) {
        assert!(v.len() <= 32);
        let roundtrip = serde_json::to_vec(&v).expect("serialize BoundedVec");
        let decoded: BoundedVec<u32, 32> =
            serde_json::from_slice(&roundtrip).expect("roundtrip BoundedVec");
        assert_eq!(decoded, v);
    }

    if let Ok(m) =
        serde_json::from_slice::<BoundedBTreeMap<BoundedStr<16>, BoundedVec<u8, 16>, 16>>(data)
    {
        assert!(m.len() <= 16);
        for (k, v) in m.as_map() {
            assert!(k.len() <= 16);
            assert!(v.len() <= 16);
        }
        let roundtrip = serde_json::to_vec(&m).expect("serialize BoundedBTreeMap");
        let decoded: BoundedBTreeMap<BoundedStr<16>, BoundedVec<u8, 16>, 16> =
            serde_json::from_slice(&roundtrip).expect("roundtrip BoundedBTreeMap");
        assert_eq!(decoded, m);
    }
});
