// sf-consentsync — Rust port: LWW wins + fail-closed effective + signed audit chain (embedded SHA-256).
use std::env;
use std::fs;

const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];

fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut data = msg.to_vec();
    let bitlen = (msg.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 { data.push(0); }
    data.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = ((chunk[i*4] as u32)<<24)|((chunk[i*4+1] as u32)<<16)|((chunk[i*4+2] as u32)<<8)|(chunk[i*4+3] as u32); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh)=(h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
        for i in 0..64 {
            let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25);
            let ch=(e&f)^((!e)&g);
            let t1=hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22);
            let maj=(a&b)^(a&c)^(b&c);
            let t2=s0.wrapping_add(maj);
            hh=g;g=f;f=e;e=d.wrapping_add(t1);d=c;c=b;b=a;a=t1.wrapping_add(t2);
        }
        h[0]=h[0].wrapping_add(a);h[1]=h[1].wrapping_add(b);h[2]=h[2].wrapping_add(c);h[3]=h[3].wrapping_add(d);
        h[4]=h[4].wrapping_add(e);h[5]=h[5].wrapping_add(f);h[6]=h[6].wrapping_add(g);h[7]=h[7].wrapping_add(hh);
    }
    let mut out=[0u8;32]; for i in 0..8 { out[i*4..i*4+4].copy_from_slice(&h[i].to_be_bytes()); } out
}
fn hex(b:&[u8])->String{ b.iter().map(|x| format!("{:02x}",x)).collect() }
fn sha_hex(s:&str)->String{ hex(&sha256(s.as_bytes())) }
fn hmac_hex(key:&[u8],msg:&str)->String{
    let mut k0=[0u8;64];
    if key.len()>64 { k0[..32].copy_from_slice(&sha256(key)); } else { k0[..key.len()].copy_from_slice(key); }
    let mut ip=[0u8;64]; let mut op=[0u8;64];
    for i in 0..64 { ip[i]=k0[i]^0x36; op[i]=k0[i]^0x5c; }
    let mut inner=ip.to_vec(); inner.extend_from_slice(msg.as_bytes());
    let ih=sha256(&inner);
    let mut outer=op.to_vec(); outer.extend_from_slice(&ih);
    hex(&sha256(&outer))
}
fn unhex(s:&str)->Vec<u8>{ (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect() }

fn wins(a_lam:i64,a_org:&str,a_hash:&str,b_lam:i64,b_org:&str,b_hash:&str)->&'static str{
    if a_lam!=b_lam { return if a_lam>b_lam {"A"} else {"B"}; }
    if a_org!=b_org { return if a_org>b_org {"A"} else {"B"}; }
    if a_hash>=b_hash {"A"} else {"B"}
}

fn main(){
    let path=env::args().nth(1).unwrap_or("../conformance/vectors.tsv".into());
    let text=fs::read_to_string(&path).expect("read");
    let (mut pass,mut fail)=(0,0);
    let mut prev=String::from("0".repeat(64));
    for line in text.lines(){
        if line.is_empty()||line.starts_with('#') { continue; }
        let f:Vec<&str>=line.split('\t').collect();
        match f[0] {
            "WINS" => {
                let w=wins(f[1].parse().unwrap(),f[2],f[3],f[4].parse().unwrap(),f[5],f[6]);
                if w==f[8] { pass+=1; } else { fail+=1; println!("WINS FAIL"); }
            }
            "EFFECTIVE" => {
                let present=f[1]=="True"; let revoked=f[2]=="True";
                let level:i64=f[3].parse().unwrap(); let required:i64=f[6].parse().unwrap();
                let expires:f64=f[4].parse().unwrap(); let now:f64=f[5].parse().unwrap();
                let (ok,reason,outlvl)= if !present { ("0","unknown",0) }
                    else if revoked { ("0","revoked",0) }
                    else if expires!=0.0 && now>=expires { ("0","expired",0) }
                    else if level<required { ("0","insufficient_level",level) }
                    else { ("1","granted",level) };
                if ok==f[8] && reason==f[9] && outlvl.to_string()==f[10] { pass+=1; }
                else { fail+=1; println!("EFFECTIVE FAIL want={}/{}/{} got={}/{}/{}",f[8],f[9],f[10],ok,reason,outlvl); }
            }
            "AUDIT" => {
                let sig=hmac_hex(&unhex(f[1]),f[2]);
                let hash=sha_hex(&format!("{}{}",prev,sig));
                if sig==f[4] && hash==f[5] { pass+=1; } else { fail+=1; println!("AUDIT FAIL"); }
                prev=hash;
            }
            _ => {}
        }
    }
    println!("rust: {} passed, {} failed",pass,fail);
    std::process::exit(if fail>0 {1} else {0});
}
