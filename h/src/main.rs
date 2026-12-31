use soroban_env_host::budget::AsBudget;
use soroban_env_host::{
    xdr::{ScErrorCode, ScErrorType},
    Env, EnvBase, Host,
};
use std::{collections::BTreeMap, io::BufRead};
#[derive(serde::Deserialize)]
struct C {
    set: u32,
    kind: String,
    pk: String,
    msg: String,
    sig: String,
    ctx: String,
    ok: bool,
}
fn main() {
    let f = std::io::BufReader::new(std::fs::File::open("../cases.jsonl").unwrap());
    let mut t: BTreeMap<(u32, String), (u32, u32)> = BTreeMap::new();
    let mut bad = 0;
    let mut other = 0;
    for l in f.lines() {
        let c: C = serde_json::from_str(&l.unwrap()).unwrap();
        let h = Host::test_host_with_recording_footprint();
        h.as_budget().reset_unlimited().unwrap();
        let b = |s: &str| h.bytes_new_from_slice(&hex::decode(s).unwrap()).unwrap();
        let (p, m, s, x) = (b(&c.pk), b(&c.msg), b(&c.sig), b(&c.ctx));
        let r = match c.set {
            44 => h.verify_sig_ml_dsa_44(p, m, s, x),
            65 => h.verify_sig_ml_dsa_65(p, m, s, x),
            _ => h.verify_sig_ml_dsa_87(p, m, s, x),
        };
        let e = t.entry((c.set, c.kind.clone())).or_default();
        e.0 += 1;
        if r.is_ok() != c.ok {
            bad += 1;
            println!(
                "MISMATCH {} {} expect {} ctxlen {}",
                c.set,
                c.kind,
                c.ok,
                c.ctx.len() / 2
            )
        } else {
            e.1 += 1
        }
        if let Err(z) = r {
            if !(z.error.is_type(ScErrorType::Crypto) && z.error.is_code(ScErrorCode::InvalidInput))
            {
                other += 1;
                println!("ERR {} {} {:?}", c.set, c.kind, z.error)
            }
        }
    }
    let mut n = 0;
    for (k, v) in &t {
        println!("{} {:16} {}/{}", k.0, k.1, v.1, v.0);
        n += v.0
    }
    println!(
        "total {n} mismatches {bad} other_errors {other} arch {}",
        std::env::consts::ARCH
    );
    if bad + other > 0 {
        std::process::exit(1)
    }
}
