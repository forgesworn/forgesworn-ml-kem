use forgesworn_ml_kem::{ml_kem_1024, ml_kem_512, ml_kem_768};
use libcrux_ml_kem::{mlkem1024, mlkem512, mlkem768};
use ml_kem::{
    Decapsulate, Kem, KeyExport, MlKem1024, MlKem512, MlKem768, Seed,
    array::Array,
    kem::InvalidKey,
};
use serde::Deserialize;
use std::fs;
use std::time::Instant;

#[derive(Deserialize)]
struct AcvpFile<G> {
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct KeyGenGroup {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    tests: Vec<KeyGenCase>,
}

#[derive(Deserialize)]
struct KeyGenCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    d: String,
    z: String,
    ek: String,
    dk: String,
}

#[derive(Deserialize)]
struct EncapDecapGroup {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    function: String,
    tests: Vec<EncapDecapCase>,
}

#[derive(Deserialize)]
struct EncapDecapCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    #[serde(default)]
    #[serde(rename = "testPassed")]
    test_passed: Option<bool>,
    #[serde(default)]
    ek: Option<String>,
    #[serde(default)]
    dk: Option<String>,
    #[serde(default)]
    c: Option<String>,
    #[serde(default)]
    k: Option<String>,
    #[serde(default)]
    m: Option<String>,
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex")
}

fn run_acvp() -> (usize, usize) {
    let mut passed = 0usize;
    let kg_raw = fs::read_to_string("vectors/ML-KEM-keyGen-FIPS203/internalProjection.json")
        .expect("read keyGen vectors");
    let kg: AcvpFile<KeyGenGroup> = serde_json::from_str(&kg_raw).unwrap();
    for g in kg.test_groups {
        for t in g.tests {
            let d: [u8; 32] = unhex(&t.d).try_into().unwrap();
            let z: [u8; 32] = unhex(&t.z).try_into().unwrap();
            let want_ek = unhex(&t.ek);
            let want_dk = unhex(&t.dk);
            match g.parameter_set.as_str() {
                "ML-KEM-512" => {
                    let (ek, dk) = ml_kem_512::keygen_from_seed(&d, &z);
                    assert_eq!(ek.as_slice(), want_ek.as_slice(), "512 keyGen ek tc {}", t.tc_id);
                    assert_eq!(dk.as_slice(), want_dk.as_slice(), "512 keyGen dk tc {}", t.tc_id);
                }
                "ML-KEM-768" => {
                    let (ek, dk) = ml_kem_768::keygen_from_seed(&d, &z);
                    assert_eq!(ek.as_slice(), want_ek.as_slice(), "768 keyGen ek tc {}", t.tc_id);
                    assert_eq!(dk.as_slice(), want_dk.as_slice(), "768 keyGen dk tc {}", t.tc_id);
                }
                "ML-KEM-1024" => {
                    let (ek, dk) = ml_kem_1024::keygen_from_seed(&d, &z);
                    assert_eq!(ek.as_slice(), want_ek.as_slice(), "1024 keyGen ek tc {}", t.tc_id);
                    assert_eq!(dk.as_slice(), want_dk.as_slice(), "1024 keyGen dk tc {}", t.tc_id);
                }
                other => panic!("unexpected parameterSet {other}"),
            }
            passed += 1;
        }
    }

    let ed_raw = fs::read_to_string("vectors/ML-KEM-encapDecap-FIPS203/internalProjection.json")
        .expect("read encapDecap vectors");
    let ed: AcvpFile<EncapDecapGroup> = serde_json::from_str(&ed_raw).unwrap();
    let mut neg_passed = 0usize;
    for g in ed.test_groups {
        for t in g.tests {
            match (g.parameter_set.as_str(), g.function.as_str()) {
                ("ML-KEM-512", "encapsulation") => {
                    let ek = unhex(t.ek.as_deref().unwrap());
                    let m: [u8; 32] = unhex(t.m.as_deref().unwrap()).try_into().unwrap();
                    let (ct, ss) = ml_kem_512::encaps_deterministic(&ek, &m).unwrap();
                    assert_eq!(ct.as_slice(), unhex(t.c.as_deref().unwrap()).as_slice());
                    assert_eq!(ss.as_slice(), unhex(t.k.as_deref().unwrap()).as_slice());
                    passed += 1;
                }
                ("ML-KEM-768", "encapsulation") => {
                    let ek = unhex(t.ek.as_deref().unwrap());
                    let m: [u8; 32] = unhex(t.m.as_deref().unwrap()).try_into().unwrap();
                    let (ct, ss) = ml_kem_768::encaps_deterministic(&ek, &m).unwrap();
                    assert_eq!(ct.as_slice(), unhex(t.c.as_deref().unwrap()).as_slice());
                    assert_eq!(ss.as_slice(), unhex(t.k.as_deref().unwrap()).as_slice());
                    passed += 1;
                }
                ("ML-KEM-1024", "encapsulation") => {
                    let ek = unhex(t.ek.as_deref().unwrap());
                    let m: [u8; 32] = unhex(t.m.as_deref().unwrap()).try_into().unwrap();
                    let (ct, ss) = ml_kem_1024::encaps_deterministic(&ek, &m).unwrap();
                    assert_eq!(ct.as_slice(), unhex(t.c.as_deref().unwrap()).as_slice());
                    assert_eq!(ss.as_slice(), unhex(t.k.as_deref().unwrap()).as_slice());
                    passed += 1;
                }
                ("ML-KEM-512", "decapsulation") => {
                    let dk = unhex(t.dk.as_deref().unwrap());
                    let ct = unhex(t.c.as_deref().unwrap());
                    let ss = ml_kem_512::decaps(&dk, &ct).unwrap();
                    assert_eq!(ss.as_slice(), unhex(t.k.as_deref().unwrap()).as_slice(), "512 decap tc {}", t.tc_id);
                    passed += 1;
                }
                ("ML-KEM-768", "decapsulation") => {
                    let dk = unhex(t.dk.as_deref().unwrap());
                    let ct = unhex(t.c.as_deref().unwrap());
                    let ss = ml_kem_768::decaps(&dk, &ct).unwrap();
                    assert_eq!(ss.as_slice(), unhex(t.k.as_deref().unwrap()).as_slice(), "768 decap tc {}", t.tc_id);
                    passed += 1;
                }
                ("ML-KEM-1024", "decapsulation") => {
                    let dk = unhex(t.dk.as_deref().unwrap());
                    let ct = unhex(t.c.as_deref().unwrap());
                    let ss = ml_kem_1024::decaps(&dk, &ct).unwrap();
                    assert_eq!(ss.as_slice(), unhex(t.k.as_deref().unwrap()).as_slice(), "1024 decap tc {}", t.tc_id);
                    passed += 1;
                }
                (ps, "encapsulationKeyCheck") => {
                    let ek = unhex(t.ek.as_deref().unwrap());
                    let want = t.test_passed.unwrap();
                    let got = match ps {
                        "ML-KEM-512" => ml_kem_512::check_ek(&ek).is_ok(),
                        "ML-KEM-768" => ml_kem_768::check_ek(&ek).is_ok(),
                        "ML-KEM-1024" => ml_kem_1024::check_ek(&ek).is_ok(),
                        _ => unreachable!(),
                    };
                    assert_eq!(got, want, "{ps} ekCheck tc {}", t.tc_id);
                    neg_passed += 1;
                }
                (ps, "decapsulationKeyCheck") => {
                    let dk = unhex(t.dk.as_deref().unwrap());
                    let want = t.test_passed.unwrap();
                    let got = match ps {
                        "ML-KEM-512" => ml_kem_512::check_dk(&dk).is_ok(),
                        "ML-KEM-768" => ml_kem_768::check_dk(&dk).is_ok(),
                        "ML-KEM-1024" => ml_kem_1024::check_dk(&dk).is_ok(),
                        _ => unreachable!(),
                    };
                    assert_eq!(got, want, "{ps} dkCheck tc {}", t.tc_id);
                    neg_passed += 1;
                }
                other => panic!("unexpected group {other:?}"),
            }
        }
    }
    (passed, neg_passed)
}

fn next_bytes<const N: usize>(state: &mut u64) -> [u8; N] {
    let mut out = [0u8; N];
    for chunk in out.chunks_mut(8) {
        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

fn run_differential() -> usize {
    let mut rng = 0xfeed_face_cafe_beefu64;
    let mut checks = 0usize;

    for i in 0..100 {
        let d = next_bytes::<32>(&mut rng);
        let z = next_bytes::<32>(&mut rng);
        let m = next_bytes::<32>(&mut rng);
        let mut seed64 = [0u8; 64];
        seed64[..32].copy_from_slice(&d);
        seed64[32..].copy_from_slice(&z);

        // --- ML-KEM-512 ---
        let (ek_ours, dk_ours) = ml_kem_512::keygen_from_seed(&d, &z);
        let (ct_ours, ss_ours) = ml_kem_512::encaps_deterministic(&ek_ours, &m).unwrap();
        assert_eq!(ml_kem_512::decaps(&dk_ours, &ct_ours).unwrap(), ss_ours);

        let dk_rc = <MlKem512 as Kem>::DecapsulationKey::from_seed(Seed::from(seed64));
        let ek_rc = dk_rc.encapsulation_key();
        let (ct_rc, ss_rc) = ek_rc.encapsulate_deterministic(&Array::from(m));
        assert_eq!(ek_ours.as_slice(), ek_rc.to_bytes().as_slice(), "512 ek diff #{i}");
        assert_eq!(ct_ours.as_slice(), ct_rc.as_slice(), "512 ct diff #{i}");
        assert_eq!(ss_ours.as_slice(), ss_rc.as_slice(), "512 ss diff #{i}");
        assert_eq!(dk_rc.decapsulate(&ct_rc).as_slice(), ss_ours.as_slice());

        let kp_lx = mlkem512::generate_key_pair(seed64);
        let (ct_lx, ss_lx) = mlkem512::encapsulate(kp_lx.public_key(), m);
        assert_eq!(ek_ours.as_slice(), kp_lx.public_key().as_slice(), "512 libcrux ek #{i}");
        assert_eq!(dk_ours.as_slice(), kp_lx.private_key().as_slice(), "512 libcrux dk #{i}");
        assert_eq!(ct_ours.as_slice(), ct_lx.as_slice(), "512 libcrux ct #{i}");
        assert_eq!(ss_ours.as_slice(), ss_lx.as_slice(), "512 libcrux ss #{i}");

        // Implicit rejection check across all 3 on mutated ct
        let mut ct_bad = ct_ours;
        ct_bad[i % ct_bad.len()] ^= 1 << (i % 8);
        let rej_ours = ml_kem_512::decaps(&dk_ours, &ct_bad).unwrap();
        let rej_rc = dk_rc.decapsulate(&Array::from(ct_bad));
        let rej_lx = mlkem512::decapsulate(kp_lx.private_key(), &ct_bad.into());
        assert_eq!(rej_ours.as_slice(), rej_rc.as_slice(), "512 rej rc #{i}");
        assert_eq!(rej_ours.as_slice(), rej_lx.as_slice(), "512 rej lx #{i}");
        checks += 1;

        // --- ML-KEM-768 ---
        let (ek_ours, dk_ours) = ml_kem_768::keygen_from_seed(&d, &z);
        let (ct_ours, ss_ours) = ml_kem_768::encaps_deterministic(&ek_ours, &m).unwrap();
        assert_eq!(ml_kem_768::decaps(&dk_ours, &ct_ours).unwrap(), ss_ours);

        let dk_rc = <MlKem768 as Kem>::DecapsulationKey::from_seed(Seed::from(seed64));
        let ek_rc = dk_rc.encapsulation_key();
        let (ct_rc, ss_rc) = ek_rc.encapsulate_deterministic(&Array::from(m));
        assert_eq!(ek_ours.as_slice(), ek_rc.to_bytes().as_slice(), "768 ek diff #{i}");
        assert_eq!(ct_ours.as_slice(), ct_rc.as_slice(), "768 ct diff #{i}");
        assert_eq!(ss_ours.as_slice(), ss_rc.as_slice(), "768 ss diff #{i}");
        assert_eq!(dk_rc.decapsulate(&ct_rc).as_slice(), ss_ours.as_slice());

        let kp_lx = mlkem768::generate_key_pair(seed64);
        let (ct_lx, ss_lx) = mlkem768::encapsulate(kp_lx.public_key(), m);
        assert_eq!(ek_ours.as_slice(), kp_lx.public_key().as_slice(), "768 libcrux ek #{i}");
        assert_eq!(dk_ours.as_slice(), kp_lx.private_key().as_slice(), "768 libcrux dk #{i}");
        assert_eq!(ct_ours.as_slice(), ct_lx.as_slice(), "768 libcrux ct #{i}");
        assert_eq!(ss_ours.as_slice(), ss_lx.as_slice(), "768 libcrux ss #{i}");

        let mut ct_bad = ct_ours;
        ct_bad[(i * 17) % ct_bad.len()] ^= 1 << (i % 8);
        let rej_ours = ml_kem_768::decaps(&dk_ours, &ct_bad).unwrap();
        let rej_rc = dk_rc.decapsulate(&Array::from(ct_bad));
        let rej_lx = mlkem768::decapsulate(kp_lx.private_key(), &ct_bad.into());
        assert_eq!(rej_ours.as_slice(), rej_rc.as_slice(), "768 rej rc #{i}");
        assert_eq!(rej_ours.as_slice(), rej_lx.as_slice(), "768 rej lx #{i}");
        checks += 1;

        // --- ML-KEM-1024 ---
        let (ek_ours, dk_ours) = ml_kem_1024::keygen_from_seed(&d, &z);
        let (ct_ours, ss_ours) = ml_kem_1024::encaps_deterministic(&ek_ours, &m).unwrap();
        assert_eq!(ml_kem_1024::decaps(&dk_ours, &ct_ours).unwrap(), ss_ours);

        let dk_rc = <MlKem1024 as Kem>::DecapsulationKey::from_seed(Seed::from(seed64));
        let ek_rc = dk_rc.encapsulation_key();
        let (ct_rc, ss_rc) = ek_rc.encapsulate_deterministic(&Array::from(m));
        assert_eq!(ek_ours.as_slice(), ek_rc.to_bytes().as_slice(), "1024 ek diff #{i}");
        assert_eq!(ct_ours.as_slice(), ct_rc.as_slice(), "1024 ct diff #{i}");
        assert_eq!(ss_ours.as_slice(), ss_rc.as_slice(), "1024 ss diff #{i}");
        assert_eq!(dk_rc.decapsulate(&ct_rc).as_slice(), ss_ours.as_slice());

        let kp_lx = mlkem1024::generate_key_pair(seed64);
        let (ct_lx, ss_lx) = mlkem1024::encapsulate(kp_lx.public_key(), m);
        assert_eq!(ek_ours.as_slice(), kp_lx.public_key().as_slice(), "1024 libcrux ek #{i}");
        assert_eq!(dk_ours.as_slice(), kp_lx.private_key().as_slice(), "1024 libcrux dk #{i}");
        assert_eq!(ct_ours.as_slice(), ct_lx.as_slice(), "1024 libcrux ct #{i}");
        assert_eq!(ss_ours.as_slice(), ss_lx.as_slice(), "1024 libcrux ss #{i}");

        let mut ct_bad = ct_ours;
        ct_bad[(i * 23) % ct_bad.len()] ^= 1 << (i % 8);
        let rej_ours = ml_kem_1024::decaps(&dk_ours, &ct_bad).unwrap();
        let rej_rc = dk_rc.decapsulate(&Array::from(ct_bad));
        let rej_lx = mlkem1024::decapsulate(kp_lx.private_key(), &ct_bad.into());
        assert_eq!(rej_ours.as_slice(), rej_rc.as_slice(), "1024 rej rc #{i}");
        assert_eq!(rej_ours.as_slice(), rej_lx.as_slice(), "1024 rej lx #{i}");
        checks += 1;
    }

    // Negative check: non-canonical ek coefficient (3329) rejected identically
    let (mut ek_bad, _) = ml_kem_768::keygen_from_seed(&[1; 32], &[2; 32]);
    ek_bad[0] = 0x01;
    ek_bad[1] = (ek_bad[1] & 0xf0) | 0x0d; // 0x0d01 = 3329
    assert!(ml_kem_768::check_ek(&ek_bad).is_err());
    assert!(matches!(
        <MlKem768 as Kem>::EncapsulationKey::new(&Array::from(ek_bad)),
        Err(InvalidKey)
    ));
    let pk_lx = mlkem768::MlKem768PublicKey::from(ek_bad);
    assert!(!mlkem768::validate_public_key(&pk_lx));

    checks
}

fn bench_us<F: FnMut()>(iters: usize, mut f: F) -> f64 {
    // Warmup
    for _ in 0..200 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    (elapsed.as_secs_f64() * 1_000_000.0) / (iters as f64)
}

fn run_benchmarks() {
    let d = [0x42u8; 32];
    let z = [0x24u8; 32];
    let m = [0x99u8; 32];
    let mut seed64 = [0u8; 64];
    seed64[..32].copy_from_slice(&d);
    seed64[32..].copy_from_slice(&z);

    let (ek_ours, dk_ours) = ml_kem_768::keygen_from_seed(&d, &z);
    let (ct_ours, _) = ml_kem_768::encaps_deterministic(&ek_ours, &m).unwrap();

    let dk_rc = <MlKem768 as Kem>::DecapsulationKey::from_seed(Seed::from(seed64));
    let ek_rc = dk_rc.encapsulation_key().clone();
    let (ct_rc, _) = ek_rc.encapsulate_deterministic(&Array::from(m));

    let kp_lx = mlkem768::generate_key_pair(seed64);
    let (ct_lx, _) = mlkem768::encapsulate(kp_lx.public_key(), m);

    let iters = 2000;
    let ours_kg = bench_us(iters, || {
        std::hint::black_box(ml_kem_768::keygen_from_seed(
            std::hint::black_box(&d),
            std::hint::black_box(&z),
        ));
    });
    let ours_en = bench_us(iters, || {
        std::hint::black_box(
            ml_kem_768::encaps_deterministic(std::hint::black_box(&ek_ours), std::hint::black_box(&m))
                .unwrap(),
        );
    });
    let ours_de = bench_us(iters, || {
        std::hint::black_box(
            ml_kem_768::decaps(std::hint::black_box(&dk_ours), std::hint::black_box(&ct_ours))
                .unwrap(),
        );
    });

    let rc_kg = bench_us(iters, || {
        std::hint::black_box(<MlKem768 as Kem>::DecapsulationKey::from_seed(
            Seed::from(std::hint::black_box(seed64)),
        ));
    });
    let rc_en = bench_us(iters, || {
        std::hint::black_box(ek_rc.encapsulate_deterministic(std::hint::black_box(&Array::from(m))));
    });
    let rc_de = bench_us(iters, || {
        std::hint::black_box(dk_rc.decapsulate(std::hint::black_box(&ct_rc)));
    });

    let lx_kg = bench_us(iters, || {
        std::hint::black_box(mlkem768::generate_key_pair(std::hint::black_box(seed64)));
    });
    let lx_en = bench_us(iters, || {
        std::hint::black_box(mlkem768::encapsulate(
            std::hint::black_box(kp_lx.public_key()),
            std::hint::black_box(m),
        ));
    });
    let lx_de = bench_us(iters, || {
        std::hint::black_box(mlkem768::decapsulate(
            std::hint::black_box(kp_lx.private_key()),
            std::hint::black_box(&ct_lx),
        ));
    });

    println!("\nML-KEM-768 warm mean latency (microseconds, {iters} iters, Apple M4 release):");
    println!("  forgesworn-ml-kem : keygen={ours_kg:6.2} us  encaps={ours_en:6.2} us  decaps={ours_de:6.2} us");
    println!("  ml-kem 0.3.2      : keygen={rc_kg:6.2} us  encaps={rc_en:6.2} us  decaps={rc_de:6.2} us");
    println!("  libcrux-ml-kem    : keygen={lx_kg:6.2} us  encaps={lx_en:6.2} us  decaps={lx_de:6.2} us");
}

fn main() {
    let (acvp_ok, acvp_val) = run_acvp();
    println!("ACVP FIPS203: {acvp_ok} AFT/encap/decap passed, {acvp_val} keyCheck cases passed");
    let diff = run_differential();
    println!("3-way differential (forgesworn vs ml-kem 0.3.2 vs libcrux-ml-kem 0.0.13): {diff} suites x seeds + negative checks passed");
    run_benchmarks();
}
