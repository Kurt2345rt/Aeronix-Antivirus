//! FeedTool: creates the update signing key pair and signs signature feeds.
//!
//!   FeedTool keygen <folder>          writes private.xml (keep secret) and public.xml (build into Aeronix)
//!   FeedTool sign <private.xml> <feed> [version]
//!                                     optionally stamps "#version N" and writes <feed>.sig
//!   FeedTool verify <public.xml> <feed>
//!
//! Keys use the .NET RSAKeyValue XML layout, so keys made by the 4.x C# FeedTool keep working.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};

fn field(xml: &str, tag: &str) -> Result<BigUint> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open).with_context(|| format!("{tag} missing"))? + open.len();
    let e = xml[s..].find(&close).with_context(|| format!("{tag} not closed"))? + s;
    Ok(BigUint::from_bytes_be(&B64.decode(xml[s..e].trim())?))
}

fn b64(n: &BigUint) -> String {
    B64.encode(n.to_bytes_be())
}

fn private_xml(k: &RsaPrivateKey) -> String {
    let p = &k.primes()[0];
    let q = &k.primes()[1];
    let one = BigUint::from(1u8);
    let dp = k.d() % (p - &one);
    let dq = k.d() % (q - &one);
    let qinv = k.crt_coefficient().unwrap_or_default();
    format!(
        "<RSAKeyValue><Modulus>{}</Modulus><Exponent>{}</Exponent><P>{}</P><Q>{}</Q><DP>{}</DP><DQ>{}</DQ><InverseQ>{}</InverseQ><D>{}</D></RSAKeyValue>",
        b64(k.n()), b64(k.e()), b64(p), b64(q), b64(&dp), b64(&dq), b64(&qinv), b64(k.d())
    )
}

fn public_xml(k: &RsaPublicKey) -> String {
    format!("<RSAKeyValue><Modulus>{}</Modulus><Exponent>{}</Exponent></RSAKeyValue>", b64(k.n()), b64(k.e()))
}

fn load_private(path: &Path) -> Result<RsaPrivateKey> {
    let x = std::fs::read_to_string(path)?;
    let k = RsaPrivateKey::from_components(field(&x, "Modulus")?, field(&x, "Exponent")?, field(&x, "D")?, vec![field(&x, "P")?, field(&x, "Q")?])?;
    k.validate()?;
    Ok(k)
}

fn load_public(path: &Path) -> Result<RsaPublicKey> {
    let x = std::fs::read_to_string(path)?;
    Ok(RsaPublicKey::new(field(&x, "Modulus")?, field(&x, "Exponent")?)?)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let dir = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("."));
            std::fs::create_dir_all(&dir)?;
            let private = dir.join("private.xml");
            if private.exists() {
                bail!("{} already exists. Move it away first; replacing the key breaks updates for installed copies.", private.display());
            }
            println!("Generating a 3072-bit RSA key...");
            let k = RsaPrivateKey::new(&mut rand::rngs::OsRng, 3072)?;
            std::fs::write(&private, private_xml(&k))?;
            std::fs::write(dir.join("public.xml"), public_xml(&k.to_public_key()))?;
            println!("Wrote {} (KEEP SECRET, never commit it)", private.display());
            println!("Wrote {}", dir.join("public.xml").display());
            println!("Copy public.xml over crates\\aeronix-core\\update_public_key.xml and rebuild.");
        }
        Some("sign") if args.len() >= 3 => {
            let k = load_private(Path::new(&args[1]))?;
            let feed_path = PathBuf::from(&args[2]);
            let mut feed = std::fs::read_to_string(&feed_path)?;
            if let Some(v) = args.get(3) {
                let v: i64 = v.parse().context("version must be a number")?;
                let body: Vec<&str> = feed.lines().filter(|l| !l.starts_with("#version ")).collect();
                feed = format!("#version {v}\n{}\n", body.join("\n"));
                std::fs::write(&feed_path, &feed)?;
            }
            if !feed.lines().find(|l| !l.trim().is_empty()).unwrap_or("").starts_with("#version ") {
                bail!("The feed must start with a '#version N' line. Pass the version as the third argument.");
            }
            let sig = k.sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(feed.as_bytes()))?;
            let sig_path = PathBuf::from(format!("{}.sig", feed_path.display()));
            std::fs::write(&sig_path, sig)?;
            println!("Signed. Upload {} and {} together.", feed_path.display(), sig_path.display());
        }
        Some("verify") if args.len() >= 3 => {
            let k = load_public(Path::new(&args[1]))?;
            let feed = std::fs::read(&args[2])?;
            let sig = std::fs::read(format!("{}.sig", args[2]))?;
            match k.verify(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&feed), &sig) {
                Ok(()) => println!("Signature OK."),
                Err(_) => bail!("Signature INVALID."),
            }
        }
        _ => {
            println!("FeedTool {}\n", env!("CARGO_PKG_VERSION"));
            println!("  FeedTool keygen <folder>");
            println!("  FeedTool sign <private.xml> <feed.txt> [version]");
            println!("  FeedTool verify <public.xml> <feed.txt>");
        }
    }
    Ok(())
}
