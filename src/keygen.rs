use ed25519_dalek::{Signer, SigningKey};
use std::path::PathBuf;

fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn unhex(s:&str)->Option<Vec<u8>>{let s=s.trim();(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).ok()).collect()}
fn b64url(bytes:&[u8])->String{
    const T:&[u8]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out=String::new();
    for chunk in bytes.chunks(3){
        let b=[chunk[0],*chunk.get(1).unwrap_or(&0),*chunk.get(2).unwrap_or(&0)];
        let n=((b[0] as u32)<<16)|((b[1] as u32)<<8)|b[2] as u32;
        out.push(T[(n>>18) as usize &63] as char);out.push(T[(n>>12) as usize &63] as char);
        if chunk.len()>1{out.push(T[(n>>6) as usize &63] as char);}
        if chunk.len()>2{out.push(T[n as usize &63] as char);}
    } out
}
fn main(){
    let args:Vec<String>=std::env::args().skip(1).collect();
    match args.first().map(|s|s.as_str()){
        Some("init") if args.len()>=2=>{
            let dir=PathBuf::from(&args[1]); std::fs::create_dir_all(&dir).unwrap();
            let priv_path=dir.join("mcgs-license-private.key");
            let pub_path=dir.join("license_public_key.txt");
            if priv_path.exists(){eprintln!("Đã có khóa riêng, không ghi đè: {}",priv_path.display());std::process::exit(1);}
            let mut seed=[0u8;32];
            // OS randomness via std hash of time/pid is NOT used; read OS source.
            #[cfg(unix)] { use std::io::Read; std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut seed).unwrap(); }
            #[cfg(windows)] {
                // BCryptGenRandom qua PowerShell không dùng; dùng rand_core của dalek.
                let sk=SigningKey::generate(&mut rand_core::OsRng);
                std::fs::write(&priv_path,hex(&sk.to_bytes())).unwrap();
                std::fs::write(&pub_path,hex(sk.verifying_key().as_bytes())).unwrap();
                println!("Đã tạo khóa riêng: {}",priv_path.display());
                println!("Khóa công khai: {}",pub_path.display());
                return;
            }
            #[cfg(unix)]
            {
                let sk=SigningKey::from_bytes(&seed);
                std::fs::write(&priv_path,hex(&sk.to_bytes())).unwrap();
                std::fs::write(&pub_path,hex(sk.verifying_key().as_bytes())).unwrap();
                println!("Đã tạo khóa riêng: {}",priv_path.display());
                println!("Khóa công khai: {}",pub_path.display());
            }
        }
        Some("pubkey") if args.len()>=2=>{
            // CI: suy khóa công khai từ khóa riêng (secret) để nhúng vào exe,
            // không cần commit license_public_key.txt thật.
            let priv_hex=std::fs::read_to_string(&args[1]).expect("Không đọc được khóa riêng");
            let seed=unhex(&priv_hex).expect("Khóa riêng hỏng");
            let sk=SigningKey::from_bytes(seed.as_slice().try_into().expect("Khóa riêng phải 32 byte"));
            println!("{}",hex(sk.verifying_key().as_bytes()));
        }
        Some("issue") if args.len()>=3=>{
            let priv_hex=std::fs::read_to_string(&args[1]).expect("Không đọc được khóa riêng");
            let seed=unhex(&priv_hex).expect("Khóa riêng hỏng");
            let sk=SigningKey::from_bytes(seed.as_slice().try_into().expect("Khóa riêng phải 32 byte"));
            let machine=args[2].trim().to_uppercase();
            let payload=serde_json::json!({"product":"mcgs-recovery","machine":machine,"plan":"full","issued_unix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d|d.as_secs()).unwrap_or(0)});
            let bytes=serde_json::to_vec(&payload).unwrap();
            let sig=sk.sign(&bytes);
            println!("MCGS1.{}.{}",b64url(&bytes),b64url(&sig.to_bytes()));
        }
        _=>{eprintln!("Cách dùng:\n  mcgs-keygen init <thư_mục_admin>\n  mcgs-keygen issue <mcgs-license-private.key> <MÃ-MÁY>\n  mcgs-keygen pubkey <mcgs-license-private.key>");std::process::exit(2);}
    }
}
