use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use minisign::{KeyAlgorithm, KeyPair, SecretKeyBox, sign};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let out = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("."));
            fs::create_dir_all(&out).unwrap();
            let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
            let pk_box = pair.pk.to_box().unwrap().into_string();
            let sk_box = pair
                .sk
                .to_box(Some("weir release signing key"))
                .unwrap()
                .into_string();
            fs::write(out.join("minisign.pub"), &pk_box).unwrap();
            fs::write(out.join("minisign.key"), &sk_box).unwrap();
            println!("{pk_box}");
        }
        Some("sign") => {
            let key_path = args.get(1).expect("secret key path");
            let file_path = args.get(2).expect("file path");
            let raw_key = fs::read_to_string(key_path).expect("read secret key");
            let key_box = SecretKeyBox::from_string(&raw_key).expect("parse secret key");
            let password = std::env::var("WEIR_MINISIGN_PASSWORD")
                .ok()
                .filter(|value| !value.is_empty());
            let sk = match password {
                Some(password) => key_box
                    .into_secret_key(Some(password))
                    .expect("unlock secret key"),
                None => key_box
                    .into_unencrypted_secret_key()
                    .expect("unencrypted secret key"),
            };
            let bytes = fs::read(file_path).expect("read file");
            let sig = sign(
                None,
                &sk,
                Cursor::new(&bytes),
                None,
                Some("weir release asset"),
            )
            .expect("sign")
            .into_string();
            let sig_path = format!("{file_path}.minisig");
            fs::write(&sig_path, &sig).unwrap();
            println!("{sig}");
        }
        _ => {
            eprintln!("usage: sign_release keygen <dir> | sign <secret.key> <file>");
            std::process::exit(2);
        }
    }
}
