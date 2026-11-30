use ed448_goldilocks_plus::{PreHasherXof, SecretKey, Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use std::io::{self, BufRead, Write};

fn bytes(request: &Value, name: &str) -> Vec<u8> {
    hex::decode(request[name].as_str().expect("missing hex field")).expect("invalid hex")
}

fn generated(label: &str, index: u64, length: usize) -> Vec<u8> {
    let mut output = vec![0; length];
    Shake256::default()
        .chain(b"ed448-rust-interop-v1:")
        .chain(label.as_bytes())
        .chain(index.to_le_bytes())
        .finalize_xof()
        .read(&mut output);
    output
}

fn handle(request: Value) -> Value {
    let operation = request["operation"].as_str().expect("missing operation");
    if operation == "generate" {
        let index = request["index"].as_u64().expect("missing index");
        let lengths = [(0, 0), (1, 1), (128, 17), (1025, 255)];
        let (message_len, context_len) = lengths[index as usize];
        return json!({
            "seed": hex::encode(generated("seed", index, 57)),
            "message": hex::encode(generated("message", index, message_len)),
            "context": hex::encode(generated("context", index, context_len)),
        });
    }

    let message = bytes(&request, "message");
    let context = bytes(&request, "context");
    let prehash = request["prehash"].as_bool().expect("missing mode");
    match operation {
        "sign" => {
            let seed: [u8; 57] = bytes(&request, "seed").try_into().expect("seed length");
            let key = SigningKey::from(&SecretKey::from(seed));
            let signature = if prehash {
                key.sign_prehashed::<PreHasherXof<Shake256>>(
                    Some(&context),
                    Shake256::default().chain(&message).into(),
                )
                .expect("sign prehash")
            } else {
                key.sign_ctx(&context, &message).expect("sign")
            };
            json!({
                "publicKey": hex::encode(key.verifying_key().as_bytes()),
                "signature": hex::encode(signature.to_bytes()),
            })
        }
        "verify" => {
            let public_key: Result<[u8; 57], _> = bytes(&request, "publicKey").try_into();
            let signature = Signature::from_slice(&bytes(&request, "signature"));
            let valid = match (public_key, signature) {
                (Ok(public_key), Ok(signature)) => match VerifyingKey::from_bytes(&public_key) {
                    Ok(key) if prehash => key
                        .verify_prehashed::<PreHasherXof<Shake256>>(
                            &signature,
                            Some(&context),
                            Shake256::default().chain(&message).into(),
                        )
                        .is_ok(),
                    Ok(key) => key.verify_ctx(&signature, &context, &message).is_ok(),
                    Err(_) => false,
                },
                _ => false,
            };
            json!({ "valid": valid })
        }
        _ => panic!("unknown operation"),
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let request = serde_json::from_str(&line.expect("stdin")).expect("JSON request");
        writeln!(stdout, "{}", handle(request)).expect("stdout");
        stdout.flush().expect("flush");
    }
}
