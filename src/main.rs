#![forbid(unsafe_code)]
//! sigmaos-age — SigmaOS age-compatible file encryption CLI.
//!
//! Usage:
//!   sigmaos-age keygen                      Generate an X25519 identity
//!   sigmaos-age encrypt -r <age1...> [-o out] <file|->
//!                                           Encrypt for recipients
//!   sigmaos-age decrypt -i <identity-file|-> [-o out] <file|->
//!                                           Decrypt with an identity
//!   sigmaos-age pubkey -i <identity-file|->
//!                                           Show the public key
//!   sigmaos-age recipients <file>           List stanzas in an encrypted file
//!
//! Identity files contain an `AGE-SECRET-KEY-1...` line (comments `#`
//! allowed). Encrypted files use the SIGAGE01 wire format.

use sigmaos_age::crypto;
use std::io::{Read, Write};
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!("usage: sigmaos-age keygen | encrypt -r <pub>... [-o out] <in> | decrypt -i <id> [-o out] <in> | pubkey -i <id> | recipients <file>");
    std::process::exit(2);
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-age: {msg}");
    ExitCode::FAILURE
}

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    if path == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .lock()
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        Ok(buf)
    } else {
        std::fs::read(path).map_err(|e| format!("{path}: {e}"))
    }
}

fn write_output(path: Option<&str>, data: &[u8]) -> Result<(), String> {
    match path {
        None | Some("-") => {
            let mut out = std::io::stdout().lock();
            out.write_all(data)
                .and_then(|_| out.flush())
                .map_err(|e| e.to_string())
        }
        Some(p) => std::fs::write(p, data).map_err(|e| format!("{p}: {e}")),
    }
}

/// Load an identity secret from a file (or stdin `-`); returns the first
/// `AGE-SECRET-KEY-1...` token found.
fn load_identity(path: &str) -> Result<String, String> {
    let text = if path == "-" {
        let mut s = String::new();
        std::io::stdin()
            .lock()
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        s
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // token may be the whole line or first whitespace-separated word
        let token = line.split_whitespace().next().unwrap_or("");
        if token.starts_with("AGE-SECRET-KEY-1") {
            return Ok(token.to_string());
        }
        // also accept bare bech32 secret without prefix? our decoder needs it
        if let Some(kp) = crypto::decode_secret(token) {
            return Ok(crypto::encode_secret(&kp.secret));
        }
    }
    Err(format!("no AGE-SECRET-KEY-1 identity found in {path}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { usage() };

    match cmd.as_str() {
        "keygen" => {
            let kp = crypto::generate_keypair();
            println!("# SigmaOS age identity — keep this file private");
            println!("{}", crypto::encode_secret(&kp.secret));
            eprintln!("# public key: {}", crypto::encode_public(&kp.public));
            ExitCode::SUCCESS
        }
        "encrypt" => {
            let mut recipients = Vec::new();
            let mut output: Option<String> = None;
            let mut input: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-r" | "--recipient" => {
                        i += 1;
                        if let Some(r) = args.get(i) {
                            recipients.push(r.clone());
                        }
                    }
                    "-o" | "--output" => {
                        i += 1;
                        output = args.get(i).cloned();
                    }
                    other => {
                        if input.is_some() {
                            eprintln!("sigmaos-age: unexpected arg '{other}'");
                            return ExitCode::FAILURE;
                        }
                        input = Some(other.to_string());
                    }
                }
                i += 1;
            }
            let Some(input) = input else { usage() };
            if recipients.is_empty() {
                return fail("encrypt requires at least one -r <age1...>");
            }
            let plaintext = match read_input(&input) {
                Ok(p) => p,
                Err(e) => return fail(e),
            };
            match crypto::seal(&recipients, &plaintext) {
                Ok(sealed) => {
                    match write_output(output.as_deref(), &crypto::encode_sealed(&sealed)) {
                        Ok(()) => {
                            eprintln!("encrypted {} -> {} recipient(s)", input, recipients.len());
                            ExitCode::SUCCESS
                        }
                        Err(e) => fail(e),
                    }
                }
                Err(e) => fail(e),
            }
        }
        "decrypt" => {
            let mut identity: Option<String> = None;
            let mut output: Option<String> = None;
            let mut input: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-i" | "--identity" => {
                        i += 1;
                        identity = args.get(i).cloned();
                    }
                    "-o" | "--output" => {
                        i += 1;
                        output = args.get(i).cloned();
                    }
                    other => {
                        if input.is_some() {
                            eprintln!("sigmaos-age: unexpected arg '{other}'");
                            return ExitCode::FAILURE;
                        }
                        input = Some(other.to_string());
                    }
                }
                i += 1;
            }
            let (Some(input), Some(id_path)) = (input, identity) else {
                usage()
            };
            let secret = match load_identity(&id_path) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            let wire = match read_input(&input) {
                Ok(w) => w,
                Err(e) => return fail(e),
            };
            let sealed = match crypto::decode_sealed(&wire) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            match crypto::open(&secret, &sealed) {
                Ok(pt) => match write_output(output.as_deref(), &pt) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fail(e),
                },
                Err(e) => fail(format!("decrypt failed: {e}")),
            }
        }
        "pubkey" => {
            let Some(id_path) = args.get(1) else { usage() };
            match load_identity(id_path) {
                Ok(secret) => match crypto::decode_secret(&secret) {
                    Some(kp) => {
                        println!("{}", crypto::encode_public(&kp.public));
                        ExitCode::SUCCESS
                    }
                    None => fail("identity did not decode"),
                },
                Err(e) => fail(e),
            }
        }
        "recipients" => {
            let Some(path) = args.get(1) else { usage() };
            let wire = match read_input(path) {
                Ok(w) => w,
                Err(e) => return fail(e),
            };
            match crypto::decode_sealed(&wire) {
                Ok(s) => {
                    for st in &s.stanzas {
                        println!("{}", st.recipient);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => usage(),
    }
}
