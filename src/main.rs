use anyhow::{Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bip32::{ChildNumber, ExtendedPrivateKey};
use bip39::{Language, Mnemonic};
use clap::{Parser, Subcommand};
use secp256k1::{
    Message, PublicKey, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, IsTerminal, Write};
use zeroize::Zeroize;

const MESSAGE_MAGIC: &[u8] = b"Zcash Signed Message:\n";
const DEFAULT_PATH: &str = "m/44'/133'/0'/0/0";

#[derive(Parser)]
#[command(
    name = "zcash-signmessage",
    about = "Sign and verify messages with a Zcash mainnet transparent key"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign a message with a 32-byte hex private key
    Sign {
        #[arg(long)]
        key: String,
        #[arg(long)]
        message: String,
    },
    /// Verify a signature against a transparent address
    Verify {
        #[arg(long)]
        address: String,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        message: String,
    },
    /// Show the transparent address for a 32-byte hex private key
    Address {
        #[arg(long)]
        key: String,
    },
    /// Derive a key from a mnemonic, by path or by matching address
    Derive {
        /// Mnemonic phrase. If omitted, it is read from stdin
        #[arg(long)]
        mnemonic: Option<String>,
        /// BIP 32 path to derive [default: m/44'/133'/0'/0/0]
        #[arg(long, conflicts_with_all = ["address", "account", "max_index"])]
        path: Option<String>,
        /// Find the key for this transparent address
        #[arg(long)]
        address: Option<String>,
        /// BIP 44 account to search with --address [default: 0]
        #[arg(long, requires = "address")]
        account: Option<u32>,
        /// Highest address index to search with --address [default: 100]
        #[arg(long, requires = "address")]
        max_index: Option<u32>,
        /// Sign this message with the derived key instead of printing the key
        #[arg(long)]
        message: Option<String>,
    },
}

fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Command::Sign { mut key, message } => {
            let sk = parse_key(&key)?;
            key.zeroize();
            print_signature(&sign_message(&sk, &message));
        }
        Command::Verify {
            address,
            signature,
            message,
        } => {
            if verify_message(&address, &signature, &message)? {
                eprint!("\x1b[92m{:<10}\x1b[0m ", "Status");
                eprintln!("\x1b[92m✓ valid\x1b[0m");
                println!("valid");
            } else {
                eprint!("\x1b[91m{:<10}\x1b[0m ", "Status");
                eprintln!("\x1b[91m✗ invalid\x1b[0m");
                println!("invalid");
                std::process::exit(1);
            }
        }
        Command::Address { mut key } => {
            let sk = parse_key(&key)?;
            key.zeroize();
            let addr = key_to_address(&sk);
            print_field("Address", "93", &addr);
            println!("{addr}");
        }
        Command::Derive {
            mnemonic,
            path,
            address,
            account,
            max_index,
            message,
        } => {
            let mut mnemonic = match mnemonic {
                Some(m) => m,
                None => read_mnemonic()?,
            };
            let master = master_key(&mnemonic)?;
            mnemonic.zeroize();

            let (sk, used_path) = match address {
                Some(target) => find_key(
                    &master,
                    target.trim(),
                    account.unwrap_or(0),
                    max_index.unwrap_or(100),
                )?,
                None => {
                    let path = path.unwrap_or_else(|| DEFAULT_PATH.to_string());
                    (derive_key(&master, &path)?, path)
                }
            };

            print_field("Path", "97", &used_path);
            print_field("Address", "93", &key_to_address(&sk));

            match message {
                Some(message) => print_signature(&sign_message(&sk, &message)),
                None => {
                    let mut bytes = sk.to_secret_bytes();
                    let mut key_hex = hex::encode(bytes);
                    bytes.zeroize();
                    print_field("Key", "95", &key_hex);
                    println!("{key_hex}");
                    key_hex.zeroize();
                }
            }
        }
    }
    Ok(())
}

fn print_field(label: &str, color: &str, value: &str) {
    eprintln!("\x1b[90m{label:<10}\x1b[0m \x1b[{color}m{value}\x1b[0m");
}

fn print_signature(signature: &str) {
    print_field("Signature", "96", signature);
    println!("{signature}");
}

fn read_mnemonic() -> Result<String> {
    if io::stdin().is_terminal() {
        eprint!("Mnemonic: ");
        io::stderr().flush()?;
    }
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if line.trim().is_empty() {
        bail!("no mnemonic provided");
    }
    Ok(line)
}

fn parse_key(key: &str) -> Result<SecretKey> {
    let mut bytes = hex::decode(key.trim()).map_err(|_| anyhow!("invalid hex key"))?;
    let arr: Option<[u8; 32]> = bytes.as_slice().try_into().ok();
    bytes.zeroize();
    let mut arr = arr.ok_or_else(|| anyhow!("private key must be 32 bytes"))?;
    let sk = SecretKey::from_secret_bytes(arr);
    arr.zeroize();
    Ok(sk?)
}

fn master_key(mnemonic: &str) -> Result<ExtendedPrivateKey<SecretKey>> {
    let mnemonic = Mnemonic::parse_in(Language::English, mnemonic.trim())?;
    let mut seed = mnemonic.to_seed("");
    let master = ExtendedPrivateKey::<SecretKey>::new(&seed);
    seed.zeroize();
    Ok(master?)
}

fn child(
    key: &ExtendedPrivateKey<SecretKey>,
    index: u32,
    hardened: bool,
) -> Result<ExtendedPrivateKey<SecretKey>> {
    Ok(key.derive_child(ChildNumber::new(index, hardened)?)?)
}

fn derive_key(master: &ExtendedPrivateKey<SecretKey>, path: &str) -> Result<SecretKey> {
    let rest = path
        .strip_prefix("m/")
        .ok_or_else(|| anyhow!("path must start with m/"))?;
    let mut key = master.clone();
    for component in rest.split('/') {
        let (digits, hardened) = match component.strip_suffix(['\'', 'h']) {
            Some(digits) => (digits, true),
            None => (component, false),
        };
        let index: u32 = digits
            .parse()
            .map_err(|_| anyhow!("invalid path component: {component:?}"))?;
        key = child(&key, index, hardened)?;
    }
    Ok(*key.private_key())
}

/// Search the external (0) and change (1) chains of a BIP 44 account.
fn find_key(
    master: &ExtendedPrivateKey<SecretKey>,
    target: &str,
    account: u32,
    max_index: u32,
) -> Result<(SecretKey, String)> {
    check_address(target)?;
    let acct = child(&child(&child(master, 44, true)?, 133, true)?, account, true)?;
    for chain in [0, 1] {
        let chain_key = child(&acct, chain, false)?;
        for index in 0..=max_index {
            let sk = *child(&chain_key, index, false)?.private_key();
            if key_to_address(&sk) == target {
                return Ok((sk, format!("m/44'/133'/{account}'/{chain}/{index}")));
            }
        }
    }
    bail!("no key for {target} in account {account} up to index {max_index}")
}

fn check_address(address: &str) -> Result<()> {
    let bytes = bs58::decode(address)
        .into_vec()
        .map_err(|_| anyhow!("invalid address"))?;
    if bytes.len() != 26
        || bytes[..2] != [0x1c, 0xb8]
        || double_sha256(&bytes[..22])[..4] != bytes[22..]
    {
        bail!("not a mainnet t1 (P2PKH) address: {address}");
    }
    Ok(())
}

fn sign_message(sk: &SecretKey, message: &str) -> String {
    let msg = Message::from_digest(message_digest(message));
    let sig = RecoverableSignature::sign_ecdsa_recoverable(msg, sk);
    let (recid, compact) = sig.serialize_compact();
    // 27 + 4 marks a compressed public key.
    let mut out = vec![31u8 + recid.to_u8()];
    out.extend_from_slice(&compact);
    B64.encode(out)
}

fn verify_message(address: &str, signature_b64: &str, message: &str) -> Result<bool> {
    let address = address.trim();
    check_address(address)?;
    let sig_bytes = B64.decode(signature_b64.trim())?;
    if sig_bytes.len() != 65 {
        bail!("signature must be 65 bytes");
    }
    let header = sig_bytes[0];
    if !(31..=34).contains(&header) {
        bail!("invalid header (only compressed-key signatures are supported)");
    }
    let recid = RecoveryId::from_u8_masked(header - 31);
    let sig = RecoverableSignature::from_compact(&sig_bytes[1..], recid)?;
    let msg = Message::from_digest(message_digest(message));
    let recovered = sig.recover_ecdsa(msg)?;
    Ok(pubkey_to_t_address(&recovered) == address)
}

fn write_var_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let len = data.len() as u64;
    if len < 253 {
        buf.push(len as u8);
    } else if len <= u16::MAX as u64 {
        buf.push(253);
        buf.extend_from_slice(&(len as u16).to_le_bytes());
    } else if len <= u32::MAX as u64 {
        buf.push(254);
        buf.extend_from_slice(&(len as u32).to_le_bytes());
    } else {
        buf.push(255);
        buf.extend_from_slice(&len.to_le_bytes());
    }
    buf.extend_from_slice(data);
}

/// Same digest as zcashd: CompactSize-prefixed magic and message, double SHA-256.
fn message_digest(message: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(MESSAGE_MAGIC.len() + message.len() + 10);
    write_var_bytes(&mut buf, MESSAGE_MAGIC);
    write_var_bytes(&mut buf, message.as_bytes());
    double_sha256(&buf)
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(data)).into()
}

fn key_to_address(sk: &SecretKey) -> String {
    pubkey_to_t_address(&PublicKey::from_secret_key(sk))
}

fn pubkey_to_t_address(pubkey: &PublicKey) -> String {
    let h160 = ripemd::Ripemd160::digest(Sha256::digest(pubkey.serialize()));
    let mut payload = vec![0x1c, 0xb8];
    payload.extend_from_slice(&h160);
    let checksum = double_sha256(&payload);
    payload.extend_from_slice(&checksum[..4]);
    bs58::encode(payload).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const TEST_ADDR: &str = "t1UYsZVJkLPeMjxEtACvSxfWuNmddpWfxzs";
    const TEST_MSG: &str = "I created Zcash transaction deadbeef, which permanently removes 0.0025 ZEC via ZIP 233 for the Network Sustainability Mechanism.";
    const TEST_SIG: &str =
        "H10h7LUQcrqHk8Q0xpb4Sz3I1RX6F4xtm/EVwQjmYrbCJXz6vDRfSg9nAhYR13fOjG8Jdp7oa1eVfLvPEyCs48I=";
    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn digest_matches_zcashd_layout() {
        let mut expected = vec![22u8];
        expected.extend_from_slice(b"Zcash Signed Message:\n");
        expected.push(2);
        expected.extend_from_slice(b"hi");
        assert_eq!(message_digest("hi"), double_sha256(&expected));
    }

    #[test]
    fn known_signature() {
        let sk = parse_key(TEST_KEY).unwrap();
        assert_eq!(key_to_address(&sk), TEST_ADDR);
        assert_eq!(sign_message(&sk, TEST_MSG), TEST_SIG);
        assert!(verify_message(TEST_ADDR, TEST_SIG, TEST_MSG).unwrap());
        assert!(!verify_message(TEST_ADDR, TEST_SIG, "tampered").unwrap());
    }

    #[test]
    fn long_message_roundtrip() {
        let sk = parse_key(TEST_KEY).unwrap();
        let msg = "z".repeat(300);
        let sig = sign_message(&sk, &msg);
        assert!(verify_message(TEST_ADDR, &sig, &msg).unwrap());
    }

    #[test]
    fn finds_key_by_address() {
        let master = master_key(TEST_MNEMONIC).unwrap();
        for path in ["m/44'/133'/0'/0/3", "m/44'/133'/0'/1/2"] {
            let addr = key_to_address(&derive_key(&master, path).unwrap());
            assert_eq!(find_key(&master, &addr, 0, 5).unwrap().1, path);
        }
        assert!(find_key(&master, TEST_ADDR, 0, 5).is_err());
    }

    // A real Mainnet signature (forum t/60689, post 2) for the key that funded transaction
    // 00092550facbea4ae62a6077fa1d53c5f88704404f77508ba0a2f2e7a0324932. Checked with separate code: the key it
    // recovers is the one in that transaction's input script, so this vector does not come from this tool's signer.
    const MAINNET_ADDR: &str = "t1XoBTEExWKptsXRUvYuKfYXi3oSeLuUkJF";
    const MAINNET_PUBKEY: &str =
        "02461ac6574b4ee69dad6cdd4b0fb1f44a0d6b165e5188e8fbc46f26b9e09675a0";
    const MAINNET_MSG: &str = "I, dismad, created Zcash transaction 00092550facbea4ae62a6077fa1d53c5f88704404f77508ba0a2f2e7a0324932, which permanently removes 0.001 ZEC via ZIP 233 for the Network Sustainability Mechanism.";
    const MAINNET_SIG: &str =
        "IOre+xAb5f9CjkT32tzA60Gv7tEoFEw36syLJxFwVb77fI4v6gMVXuSOJQJ/WpH+Jlj3iy55KQd39GoJvxnf/no=";
    // The first signature posted (post 1). It recovers t1LtWH2UqoFDzFHczWYAjXTFQFTmFRr4iwa, so it must not verify
    // for the address it was posted with.
    const POST1_ADDR: &str = "t1ZtGZPXidE82XSoRLdNQRPLwuqss7BFJ91";
    const POST1_SIG: &str =
        "IJKYiWw7vyvvS8sEg31QqRFVLR8QQno91jinHQIM9gh5Z8S/z+hw8ZJ0SIRyaauoPNcoqt8811AMY3nHs0yfxIw=";

    #[test]
    fn verifies_a_real_mainnet_signature() {
        assert!(verify_message(MAINNET_ADDR, MAINNET_SIG, MAINNET_MSG).unwrap());
        assert!(!verify_message(MAINNET_ADDR, MAINNET_SIG, "tampered").unwrap());
        let bytes = B64.decode(MAINNET_SIG).unwrap();
        let sig = RecoverableSignature::from_compact(
            &bytes[1..],
            RecoveryId::from_u8_masked(bytes[0] - 31),
        )
        .unwrap();
        let key = sig
            .recover_ecdsa(Message::from_digest(message_digest(MAINNET_MSG)))
            .unwrap();
        assert_eq!(hex::encode(key.serialize()), MAINNET_PUBKEY);
    }

    #[test]
    fn rejects_the_first_posted_signature() {
        assert!(!verify_message(POST1_ADDR, POST1_SIG, MAINNET_MSG).unwrap());
        assert!(
            verify_message(
                "t1LtWH2UqoFDzFHczWYAjXTFQFTmFRr4iwa",
                POST1_SIG,
                MAINNET_MSG
            )
            .unwrap()
        );
    }
}
