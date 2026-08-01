//! IronCrypt Lab — consumer app used to validate the library API before crates.io.
//!
//! Scenarios:
//! - `password`  — encrypt + verify a password (happy path + wrong password)
//! - `file`      — stream-encrypt / decrypt a file
//! - `blob`      — binary round-trip via encrypt_binary_data
//! - `negative`  — tampered ciphertext must fail to decrypt
//! - `all`       — run every scenario in a fresh temp workspace

use clap::{Parser, Subcommand};
use ironcrypt::{
    algorithms::SymmetricAlgorithm, config::KeyManagementConfig, decrypt_stream, encrypt_stream,
    load_any_private_key, Argon2Config, DataType, EncryptedData, IronCrypt, IronCryptConfig,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "ironcrypt-lab",
    about = "Concrete IronCrypt consumer — validate the library before crates.io"
)]
struct Cli {
    /// Path to an ironcrypt.toml (optional; secure defaults otherwise).
    #[arg(long, global = true, env = "IRONCRYPT_CONFIG_FILE")]
    config: Option<PathBuf>,

    /// Directory where RSA keys are stored / generated.
    #[arg(long, global = true, default_value = ".lab/keys")]
    keys_dir: PathBuf,

    /// Key version label used for recipients.
    #[arg(long, global = true, default_value = "v1")]
    key_version: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Encrypt then verify a password (plus a deliberate wrong-password check).
    Password {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Stream-encrypt / decrypt a file.
    File {
        #[command(subcommand)]
        action: FileAction,
    },
    /// Encrypt/decrypt an arbitrary binary blob in memory (JSON envelope).
    Blob {
        /// Input file to encrypt (defaults to a small generated payload).
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Prove that a tampered ciphertext is rejected.
    Negative {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Run password + file + blob + negative in an isolated temp workspace.
    All,
}

#[derive(Subcommand, Debug)]
enum FileAction {
    Encrypt {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    Decrypt {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Encrypt then decrypt a sample file and compare hashes.
    Roundtrip {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => {
            println!("\n✅ lab OK");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("\n❌ lab failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Password { password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_password(&crypt, &password)?;
        }
        Commands::File { action } => match action {
            FileAction::Encrypt {
                input,
                output,
                password,
            } => {
                let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
                file_encrypt(&crypt, &input, &output, password, &cli.key_version)?;
            }
            FileAction::Decrypt {
                input,
                output,
                password,
            } => {
                // Ensure key material exists / is loadable under keys_dir.
                let _crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
                file_decrypt(
                    &cli.keys_dir,
                    &cli.key_version,
                    &input,
                    &output,
                    &password,
                )?;
            }
            FileAction::Roundtrip { password } => {
                let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
                scenario_file_roundtrip(&crypt, &cli.keys_dir, &password, &cli.key_version)?;
            }
        },
        Commands::Blob { input, password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_blob(&crypt, input.as_deref(), &password)?;
        }
        Commands::Negative { password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_negative(&crypt, &password)?;
        }
        Commands::All => {
            let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
            let keys = tmp.path().join("keys");
            let crypt = init_crypt(&cli.config, &keys, &cli.key_version).await?;
            println!("== password ==");
            scenario_password(&crypt, "LabStr0ng!Pass99")?;
            println!("\n== file roundtrip ==");
            scenario_file_roundtrip(&crypt, &keys, "LabStr0ng!Pass99", &cli.key_version)?;
            println!("\n== blob ==");
            scenario_blob(&crypt, None, "LabStr0ng!Pass99")?;
            println!("\n== negative ==");
            scenario_negative(&crypt, "LabStr0ng!Pass99")?;
        }
    }
    Ok(())
}

async fn init_crypt(
    config_path: &Option<PathBuf>,
    keys_dir: &Path,
    key_version: &str,
) -> Result<IronCrypt, String> {
    fs::create_dir_all(keys_dir).map_err(|e| format!("create keys dir: {e}"))?;

    let mut config = match config_path {
        Some(path) => {
            let path_str = path
                .to_str()
                .ok_or_else(|| format!("non-UTF8 config path: {}", path.display()))?;
            IronCryptConfig::from_file(path_str)
                .map_err(|e| format!("load config {}: {e}", path.display()))?
        }
        None => IronCryptConfig::default(),
    };

    // Lab always pins key location so runs stay isolated / reproducible.
    let mut data_type_config = HashMap::new();
    data_type_config.insert(
        DataType::Generic,
        KeyManagementConfig {
            key_directory: keys_dir.display().to_string(),
            key_version: key_version.to_string(),
            passphrase: None,
        },
    );
    config.data_type_config = Some(data_type_config);

    // Slightly cheaper Argon2 for interactive lab runs unless config overrides.
    if config_path.is_none() {
        config.argon2_memory_cost = 32768;
        config.argon2_time_cost = 2;
    }

    IronCrypt::new(config, DataType::Generic)
        .await
        .map_err(|e| format!("IronCrypt::new: {e}"))
}

fn scenario_password(crypt: &IronCrypt, password: &str) -> Result<(), String> {
    println!("Encrypting password…");
    let json = crypt
        .encrypt_password(password)
        .map_err(|e| format!("encrypt_password: {e}"))?;

    // Must not leak the Argon2 hash in cleartext JSON.
    if json.contains("$argon2") {
        return Err("encrypted JSON leaks Argon2 hash in cleartext".into());
    }

    let ok = crypt
        .verify_password(&json, password)
        .map_err(|e| format!("verify_password: {e}"))?;
    if !ok {
        return Err("correct password failed verification".into());
    }
    println!("verify(correct) → true");

    match crypt.verify_password(&json, "WrongPassword!!!") {
        Ok(true) => return Err("wrong password unexpectedly verified".into()),
        Ok(false) => println!("verify(wrong) → false"),
        Err(e) => println!("verify(wrong) → error (accepted): {e}"),
    }

    println!("password scenario OK ({} bytes JSON)", json.len());
    Ok(())
}

fn scenario_file_roundtrip(
    crypt: &IronCrypt,
    keys_dir: &Path,
    password: &str,
    key_version: &str,
) -> Result<(), String> {
    let dir = PathBuf::from(".lab");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let plain = dir.join("sample.txt");
    let enc = dir.join("sample.txt.enc");
    let out = dir.join("sample.out.txt");

    let payload = b"ironcrypt-lab stream payload - hello from the consumer app\n";
    fs::write(&plain, payload).map_err(|e| e.to_string())?;

    file_encrypt(crypt, &plain, &enc, password.to_string(), key_version)?;
    file_decrypt(keys_dir, key_version, &enc, &out, password)?;

    let recovered = fs::read(&out).map_err(|e| e.to_string())?;
    if recovered != payload {
        return Err("file roundtrip mismatch".into());
    }
    println!(
        "file roundtrip OK (sha256={})",
        hex::encode(Sha256::digest(&recovered))
    );
    Ok(())
}

fn file_encrypt(
    crypt: &IronCrypt,
    input: &Path,
    output: &Path,
    mut password: String,
    key_version: &str,
) -> Result<(), String> {
    let mut source = File::open(input).map_err(|e| format!("open {}: {e}", input.display()))?;
    let mut dest =
        File::create(output).map_err(|e| format!("create {}: {e}", output.display()))?;

    let argon = Argon2Config {
        memory_cost: crypt.config.argon2_memory_cost,
        time_cost: crypt.config.argon2_time_cost,
        parallelism: crypt.config.argon2_parallelism,
    };
    let recipients = vec![(crypt.public_key(), key_version)];

    encrypt_stream(
        &mut source,
        &mut dest,
        &mut password,
        recipients,
        None,
        &crypt.config.password_criteria,
        argon,
        true,
        SymmetricAlgorithm::Aes256Gcm,
    )
    .map_err(|e| format!("encrypt_stream: {e}"))?;

    println!("encrypted {} → {}", input.display(), output.display());
    Ok(())
}

fn file_decrypt(
    keys_dir: &Path,
    key_version: &str,
    input: &Path,
    output: &Path,
    password: &str,
) -> Result<(), String> {
    let mut source = File::open(input).map_err(|e| format!("open {}: {e}", input.display()))?;
    let mut dest =
        File::create(output).map_err(|e| format!("create {}: {e}", output.display()))?;

    let key_path = keys_dir.join(format!("private_key_{key_version}.pem"));
    let private_key = load_any_private_key(key_path.to_str().unwrap_or_default(), None)
        .map_err(|e| format!("load private key {}: {e}", key_path.display()))?;

    decrypt_stream(
        &mut source,
        &mut dest,
        &private_key,
        key_version,
        password,
        None,
    )
    .map_err(|e| format!("decrypt_stream: {e}"))?;

    println!("decrypted {} → {}", input.display(), output.display());
    Ok(())
}

fn scenario_blob(crypt: &IronCrypt, input: Option<&Path>, password: &str) -> Result<(), String> {
    let data = match input {
        Some(path) => fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?,
        None => b"secret-config-bytes\x00\x01\x02".to_vec(),
    };
    let digest_in = Sha256::digest(&data);

    let json = crypt
        .encrypt_binary_data(&data, password)
        .map_err(|e| format!("encrypt_binary_data: {e}"))?;
    let out = crypt
        .decrypt_binary_data(&json, password)
        .map_err(|e| format!("decrypt_binary_data: {e}"))?;

    if Sha256::digest(&out) != digest_in {
        return Err("blob roundtrip hash mismatch".into());
    }
    println!(
        "blob roundtrip OK ({} bytes → {} JSON chars)",
        data.len(),
        json.len()
    );
    Ok(())
}

fn scenario_negative(crypt: &IronCrypt, password: &str) -> Result<(), String> {
    let json = crypt
        .encrypt_binary_data(b"tamper-me", password)
        .map_err(|e| format!("encrypt_binary_data: {e}"))?;

    let mut ed: EncryptedData =
        serde_json::from_str(&json).map_err(|e| format!("parse EncryptedData: {e}"))?;
    let mut chars: Vec<u8> = ed.ciphertext.into_bytes();
    let mid = chars.len() / 2;
    if let Some(b) = chars.get_mut(mid) {
        *b = if *b == b'A' { b'B' } else { b'A' };
    }
    ed.ciphertext = String::from_utf8(chars).map_err(|e| e.to_string())?;
    let tampered = serde_json::to_string(&ed).map_err(|e| e.to_string())?;

    match crypt.decrypt_binary_data(&tampered, password) {
        Ok(_) => Err("tampered ciphertext decrypted successfully — FAIL".into()),
        Err(e) => {
            println!("tampered ciphertext rejected as expected: {e}");
            Ok(())
        }
    }
}
