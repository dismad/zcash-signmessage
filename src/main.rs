use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bip32::{ChildNumber, ExtendedPrivateKey};
use bip39::{Language, Mnemonic};
use clap::{Parser, Subcommand};
use secp256k1::{
    ecdsa::{RecoverableSignature, RecoveryId},
    Message, PublicKey, SecretKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[derive(Parser)]
#[command(name = "zcash-signmessage")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Sign {
        #[arg(long)]
        key: String,
        #[arg(long)]
        message: String,
    },
    Verify {
        #[arg(long)]
        address: String,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        message: String,
    },
    Address {
        #[arg(long)]
        key: String,
    },
    Derive {
        #[arg(long)]
        mnemonic: String,
        #[arg(long, default_value = "m/44'/133'/0'/0/0")]
        path: String,
    },
}

fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Command::Sign { key, message } => {
            let mut arr = parse_key(&key)?;
            let sk = SecretKey::from_secret_bytes(arr)?;
            let signature = sign_message(&sk, &message)?;
            println!("{signature}");
            arr.zeroize();
        }
        Command::Verify {
            address,
            signature,
            message,
        } => {
            let ok = verify_message(&address, &signature, &message)?;
            if ok {
                eprint!("\x1b[92m{:<10}\x1b[0m ", "Status");
                eprintln!("\x1b[92m✓ valid\x1b[0m");
                println!("valid");
            } else {
                eprint!("\x1b[91m{:<10}\x1b[0m ", "Status");
                eprintln!("\x1b[91m✗ invalid\x1b[0m");
                println!("invalid");
            }
        }
        Command::Address { key } => {
            let mut arr = parse_key(&key)?;
            let sk = SecretKey::from_secret_bytes(arr)?;
            let pubkey = PublicKey::from_secret_key(&sk);
            let addr = pubkey_to_t_address(&pubkey);
            eprint!("\x1b[90m{:<10}\x1b[0m ", "Address");
            eprintln!("\x1b[93m{addr}\x1b[0m");
            println!("{addr}");
            arr.zeroize();
        }
        Command::Derive { mnemonic, path } => {
            let key_hex = derive_key(&mnemonic, &path)?;
            eprint!("\x1b[90m{:<10}\x1b[0m ", "Key");
            eprintln!("\x1b[96m{key_hex}\x1b[0m");
            println!("{key_hex}");
        }
    }
    Ok(())
}

fn parse_key(key: &str) -> Result<[u8; 32]> {
    let key_bytes = hex::decode(key).map_err(|_| anyhow!("invalid hex key"))?;
    if key_bytes.len() != 32 {
        return Err(anyhow!("private key must be 32 bytes"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&key_bytes);
    Ok(arr)
}

fn derive_key(mnemonic: &str, path: &str) -> Result<String> {
    let mnemonic = Mnemonic::parse_in(Language::English, mnemonic)?;
    let seed = mnemonic.to_seed("");
    let mut key = ExtendedPrivateKey::<SecretKey>::new(&seed)?;
    for component in path.trim_start_matches("m/").split('/') {
        if component.is_empty() {
            continue;
        }
        let hardened = component.ends_with('\'');
        let index_str = component.trim_end_matches('\'');
        let index: u32 = index_str.parse()?;
        let child = ChildNumber::new(index, hardened)?;
        key = key.derive_child(child)?;
    }
    Ok(hex::encode(key.private_key().to_secret_bytes()))
}

fn sign_message(sk: &SecretKey, message: &str) -> Result<String> {
    let digest = message_digest(message);
    let msg = Message::from_digest(digest);
    let sig = RecoverableSignature::sign_ecdsa_recoverable(msg, sk);
    let (recid, compact) = sig.serialize_compact();
    let mut out = vec![31u8 + recid.to_u8()];
    out.extend_from_slice(&compact);
    Ok(B64.encode(out))
}

fn verify_message(address: &str, signature_b64: &str, message: &str) -> Result<bool> {
    let sig_bytes = B64.decode(signature_b64)?;
    if sig_bytes.len() != 65 {
        return Err(anyhow!("signature must be 65 bytes"));
    }
    let header = sig_bytes[0];
    if !(31..=34).contains(&header) {
        return Err(anyhow!("invalid header"));
    }
    let recid = RecoveryId::from_u8_masked(header - 31);
    let compact = &sig_bytes[1..];
    let sig = RecoverableSignature::from_compact(compact, recid)?;
    let digest = message_digest(message);
    let msg = Message::from_digest(digest);
    let recovered = sig.recover_ecdsa(msg)?;
    let derived = pubkey_to_t_address(&recovered);
    Ok(derived == address)
}

fn message_digest(message: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"Zcash Signed Message:\n");
    let len = message.len() as u64;
    if len < 253 {
        hasher.update(&[len as u8]);
    } else if len <= u16::MAX as u64 {
        hasher.update(&[253]);
        hasher.update(&(len as u16).to_le_bytes());
    } else {
        hasher.update(&[254]);
        hasher.update(&len.to_le_bytes());
    }
    hasher.update(message.as_bytes());
    let first = hasher.finalize();
    let mut hasher2 = Sha256::new();
    hasher2.update(first);
    hasher2.finalize().into()
}

fn pubkey_to_t_address(pubkey: &PublicKey) -> String {
    let compressed = pubkey.serialize();
    let sha = Sha256::digest(compressed);
    let mut ripemd = ripemd::Ripemd160::new();
    ripemd.update(sha);
    let h160 = ripemd.finalize();
    let mut payload = vec![0x1c, 0xb8];
    payload.extend_from_slice(&h160);
    let checksum = &Sha256::digest(Sha256::digest(&payload))[..4];
    payload.extend_from_slice(checksum);
    bs58::encode(payload).into_string()
}
