# zcash-signmessage

Sign and verify messages with a Zcash transparent (P2PKH) spending key. Compatible with `zcash-cli verifymessage`.

## Build

```bash
cargo build --release
```

## Usage

### Derive a key from a mnemonic

```bash
./target/release/zcash-signmessage derive \
  --mnemonic "word1 word2 ... word24" \
  --path "m/44'/133'/0'/0/0"
```

### Sign

```bash
./target/release/zcash-signmessage sign \
  --key <32-byte-hex> \
  --message "Your message"
```

### Verify

```bash
./target/release/zcash-signmessage verify \
  --address t1... \
  --signature <base64> \
  --message "Your message"
```

### Address from key

```bash
./target/release/zcash-signmessage address --key <32-byte-hex>
```

## Example

```bash
KEY=0000000000000000000000000000000000000000000000000000000000000001
MSG="I created Zcash transaction deadbeef, which permanently removes 0.0025 ZEC via ZIP 233."

ADDR=$(./target/release/zcash-signmessage address --key "$KEY")
SIG=$(./target/release/zcash-signmessage sign --key "$KEY" --message "$MSG")

./target/release/zcash-signmessage verify --address "$ADDR" --signature "$SIG" --message "$MSG"
```

The message format is CompactSize length (22) + `Zcash Signed Message:\n` + CompactSize length + message, double-SHA256, recoverable ECDSA (header 31 + recid).


## Security

This tool handles raw private keys and mnemonics. It does not encrypt them, does not zeroize all intermediate values, and is not audited. Use it only for small experimental amounts and on machines you control. Do not use it for production funds.
