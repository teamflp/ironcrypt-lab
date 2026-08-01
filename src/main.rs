//! # ironcrypt-lab
//!
//! Application **consommateur** d’IronCrypt (pas le crate lui-même).
//! Sert à valider l’API publique avant une publication crates.io.
//!
//! ## Scénarios CLI
//!
//! | Commande        | API exercée |
//! |-----------------|-------------|
//! | `password`      | `encrypt_password` / `verify_password` |
//! | `file …`        | `encrypt_stream` / `decrypt_stream` |
//! | `blob`          | `encrypt_binary_data` / `decrypt_binary_data` |
//! | `sign`          | `sign` / `verify` |
//! | `rotate`        | `re_encrypt_data` (v1 → v2) |
//! | `criteria`      | `PasswordCriteria::validate` |
//! | `chacha`        | stream avec `ChaCha20Poly1305` |
//! | `signed-file`   | stream chiffré **et** signé |
//! | `negative`      | ciphertext altéré doit échouer |
//! | `all`           | enchaîne tout dans un workspace temporaire |
//!
//! Lancer : `cargo run -- all`

use clap::{Parser, Subcommand};
use ironcrypt::{
    algorithms::SymmetricAlgorithm, config::KeyManagementConfig, decrypt_stream, encrypt_stream,
    generate_rsa_keys, load_any_private_key, save_keys_to_files, Argon2Config, DataType,
    EncryptedData, IronCrypt, IronCryptConfig, PasswordCriteria, PrivateKey, PublicKey,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "ironcrypt-lab",
    about = "Consommateur IronCrypt — valide l'API avant crates.io"
)]
struct Cli {
    /// Fichier TOML IronCrypt (sinon defaults). Équivalent : `IRONCRYPT_CONFIG_FILE`.
    #[arg(long, global = true, env = "IRONCRYPT_CONFIG_FILE")]
    config: Option<PathBuf>,

    /// Répertoire des clés RSA (générées à la volée si absentes).
    #[arg(long, global = true, default_value = ".lab/keys")]
    keys_dir: PathBuf,

    /// Version de clé utilisée comme destinataire (ex. `v1`).
    #[arg(long, global = true, default_value = "v1")]
    key_version: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Chiffre puis vérifie un mot de passe (+ refus du mauvais mot de passe).
    Password {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Chiffre / déchiffre un fichier en streaming.
    File {
        #[command(subcommand)]
        action: FileAction,
    },
    /// Round-trip d’un blob binaire (enveloppe JSON en mémoire).
    Blob {
        /// Fichier source (sinon un petit payload de démo).
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Signe un message puis vérifie la signature (et refuse un message altéré).
    Sign {
        #[arg(long, default_value = "message a signer pour le lab")]
        message: String,
    },
    /// Re-chiffre un blob de la clé v1 vers une nouvelle clé v2 (`re_encrypt_data`).
    Rotate {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Vérifie qu’un mot de passe trop faible est rejeté par `PasswordCriteria`.
    Criteria,
    /// Round-trip fichier avec XChaCha20-Poly1305 au lieu d’AES-GCM.
    Chacha {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Fichier chiffré avec signature du plaintext dans l’en-tête du stream.
    SignedFile {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Ciphertext JSON volontairement altéré → déchiffrement doit échouer.
    Negative {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
    /// Enchaîne tous les scénarios dans un répertoire temporaire isolé.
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
    /// Chiffre puis déchiffre un fichier d’exemple et compare les hashes.
    Roundtrip {
        #[arg(long, default_value = "LabStr0ng!Pass99")]
        password: String,
    },
}

// ---------------------------------------------------------------------------
// Entrée
// ---------------------------------------------------------------------------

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
                file_encrypt(
                    &crypt,
                    &input,
                    &output,
                    password,
                    &cli.key_version,
                    SymmetricAlgorithm::Aes256Gcm,
                    None,
                )?;
            }
            FileAction::Decrypt {
                input,
                output,
                password,
            } => {
                // Garantit que le matériel de clé existe sous keys_dir.
                let _crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
                file_decrypt(
                    &cli.keys_dir,
                    &cli.key_version,
                    &input,
                    &output,
                    &password,
                    None,
                )?;
            }
            FileAction::Roundtrip { password } => {
                let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
                scenario_file_roundtrip(
                    &crypt,
                    &cli.keys_dir,
                    &password,
                    &cli.key_version,
                    SymmetricAlgorithm::Aes256Gcm,
                    false,
                )?;
            }
        },
        Commands::Blob { input, password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_blob(&crypt, input.as_deref(), &password)?;
        }
        Commands::Sign { message } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_sign(&crypt, message.as_bytes())?;
        }
        Commands::Rotate { password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_rotate(&crypt, &cli.keys_dir, &password)?;
        }
        Commands::Criteria => {
            scenario_criteria()?;
        }
        Commands::Chacha { password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_file_roundtrip(
                &crypt,
                &cli.keys_dir,
                &password,
                &cli.key_version,
                SymmetricAlgorithm::ChaCha20Poly1305,
                false,
            )?;
        }
        Commands::SignedFile { password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_file_roundtrip(
                &crypt,
                &cli.keys_dir,
                &password,
                &cli.key_version,
                SymmetricAlgorithm::Aes256Gcm,
                true, // avec signature
            )?;
        }
        Commands::Negative { password } => {
            let crypt = init_crypt(&cli.config, &cli.keys_dir, &cli.key_version).await?;
            scenario_negative(&crypt, &password)?;
        }
        Commands::All => run_all(&cli).await?,
    }
    Ok(())
}

/// Enchaîne tous les scénarios dans un tempdir pour ne pas polluer `.lab/`.
async fn run_all(cli: &Cli) -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let keys = tmp.path().join("keys");
    let crypt = init_crypt(&cli.config, &keys, &cli.key_version).await?;
    let password = "LabStr0ng!Pass99";

    println!("== password ==");
    scenario_password(&crypt, password)?;

    println!("\n== file roundtrip (AES-GCM) ==");
    scenario_file_roundtrip(
        &crypt,
        &keys,
        password,
        &cli.key_version,
        SymmetricAlgorithm::Aes256Gcm,
        false,
    )?;

    println!("\n== file roundtrip (ChaCha20-Poly1305) ==");
    scenario_file_roundtrip(
        &crypt,
        &keys,
        password,
        &cli.key_version,
        SymmetricAlgorithm::ChaCha20Poly1305,
        false,
    )?;

    println!("\n== signed file stream ==");
    scenario_file_roundtrip(
        &crypt,
        &keys,
        password,
        &cli.key_version,
        SymmetricAlgorithm::Aes256Gcm,
        true,
    )?;

    println!("\n== blob ==");
    scenario_blob(&crypt, None, password)?;

    println!("\n== sign / verify ==");
    scenario_sign(&crypt, b"ironcrypt-lab signature payload")?;

    println!("\n== key rotation v1 -> v2 ==");
    scenario_rotate(&crypt, &keys, password)?;

    println!("\n== password criteria ==");
    scenario_criteria()?;

    println!("\n== negative (tamper) ==");
    scenario_negative(&crypt, password)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Initialisation IronCrypt
// ---------------------------------------------------------------------------

/// Charge la config, force le répertoire de clés du lab, puis appelle `IronCrypt::new`.
///
/// Important pour un consommateur crates.io :
/// - `default-features = false` côté Cargo.toml (pas besoin de cli/daemon/cloud)
/// - le chemin des clés est **explicite** via `data_type_config` (pas de magie CWD)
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

    // Toujours pin le keystore du lab pour des runs reproductibles / isolés.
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

    // Argon2 un peu moins coûteux pour des runs interactifs (sauf si TOML fourni).
    if config_path.is_none() {
        config.argon2_memory_cost = 32768;
        config.argon2_time_cost = 2;
    }

    IronCrypt::new(config, DataType::Generic)
        .await
        .map_err(|e| format!("IronCrypt::new: {e}"))
}

fn argon_from(crypt: &IronCrypt) -> Argon2Config {
    Argon2Config {
        memory_cost: crypt.config.argon2_memory_cost,
        time_cost: crypt.config.argon2_time_cost,
        parallelism: crypt.config.argon2_parallelism,
    }
}

// ---------------------------------------------------------------------------
// Scénarios
// ---------------------------------------------------------------------------

/// Mot de passe : chiffrement hybride + vérif + absence de fuite du hash Argon2.
fn scenario_password(crypt: &IronCrypt, password: &str) -> Result<(), String> {
    println!("Encrypting password…");
    let json = crypt
        .encrypt_password(password)
        .map_err(|e| format!("encrypt_password: {e}"))?;

    // Régression de sécu : le hash ne doit plus apparaître en clair dans le JSON.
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

    // Mauvais mot de passe : `false` ou erreur sont tous deux acceptables.
    match crypt.verify_password(&json, "WrongPassword!!!") {
        Ok(true) => return Err("wrong password unexpectedly verified".into()),
        Ok(false) => println!("verify(wrong) → false"),
        Err(e) => println!("verify(wrong) → error (accepted): {e}"),
    }

    println!("password scenario OK ({} bytes JSON)", json.len());
    Ok(())
}

/// Round-trip fichier via l’API stream (AES-GCM ou ChaCha, optionnellement signé).
fn scenario_file_roundtrip(
    crypt: &IronCrypt,
    keys_dir: &Path,
    password: &str,
    key_version: &str,
    algo: SymmetricAlgorithm,
    with_signature: bool,
) -> Result<(), String> {
    let dir = PathBuf::from(".lab");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    // Noms distincts pour ne pas écraser les artefacts entre scénarios.
    let tag = match (algo, with_signature) {
        (SymmetricAlgorithm::ChaCha20Poly1305, _) => "chacha",
        (_, true) => "signed",
        _ => "aes",
    };
    let plain = dir.join(format!("sample-{tag}.txt"));
    let enc = dir.join(format!("sample-{tag}.txt.enc"));
    let out = dir.join(format!("sample-{tag}.out.txt"));

    let payload = format!(
        "ironcrypt-lab stream payload ({tag}) - hello from the consumer app\n"
    );
    fs::write(&plain, payload.as_bytes()).map_err(|e| e.to_string())?;

    // Clé privée chargée uniquement si on signe / vérifie la signature.
    let signing_private = if with_signature {
        Some(load_private(keys_dir, key_version)?)
    } else {
        None
    };
    let signing = signing_private
        .as_ref()
        .map(|k| (k, key_version));

    file_encrypt(
        crypt,
        &plain,
        &enc,
        password.to_string(),
        key_version,
        algo,
        signing,
    )?;

    let verifying = if with_signature {
        Some(crypt.public_key())
    } else {
        None
    };
    file_decrypt(
        keys_dir,
        key_version,
        &enc,
        &out,
        password,
        verifying,
    )?;

    // Contrôle négatif : mauvais mot de passe sur le même ciphertext.
    let bad_out = dir.join(format!("sample-{tag}.bad.txt"));
    match file_decrypt(
        keys_dir,
        key_version,
        &enc,
        &bad_out,
        "TotallyWr0ng!Pass",
        verifying,
    ) {
        Ok(()) => return Err(format!("[{tag}] wrong password decrypted the stream")),
        Err(e) => println!("[{tag}] wrong password rejected: {e}"),
    }

    let recovered = fs::read(&out).map_err(|e| e.to_string())?;
    if recovered != payload.as_bytes() {
        return Err(format!("[{tag}] file roundtrip mismatch"));
    }
    println!(
        "[{tag}] file roundtrip OK (sha256={})",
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
    algo: SymmetricAlgorithm,
    signing_key: Option<(&PrivateKey, &str)>,
) -> Result<(), String> {
    let mut source = File::open(input).map_err(|e| format!("open {}: {e}", input.display()))?;
    let mut dest =
        File::create(output).map_err(|e| format!("create {}: {e}", output.display()))?;

    // Un seul destinataire : la clé publique gérée par cette instance IronCrypt.
    let recipients = vec![(crypt.public_key(), key_version)];

    encrypt_stream(
        &mut source,
        &mut dest,
        &mut password,
        recipients,
        signing_key,
        &crypt.config.password_criteria,
        argon_from(crypt),
        true, // hasher aussi le mot de passe dans les métadonnées sensibles
        algo,
    )
    .map_err(|e| format!("encrypt_stream: {e}"))?;

    println!(
        "encrypted {} → {} ({:?}{})",
        input.display(),
        output.display(),
        algo,
        if signing_key.is_some() {
            ", signed"
        } else {
            ""
        }
    );
    Ok(())
}

fn file_decrypt(
    keys_dir: &Path,
    key_version: &str,
    input: &Path,
    output: &Path,
    password: &str,
    verifying_key: Option<&PublicKey>,
) -> Result<(), String> {
    let mut source = File::open(input).map_err(|e| format!("open {}: {e}", input.display()))?;
    let mut dest =
        File::create(output).map_err(|e| format!("create {}: {e}", output.display()))?;

    let private_key = load_private(keys_dir, key_version)?;

    decrypt_stream(
        &mut source,
        &mut dest,
        &private_key,
        key_version,
        password,
        verifying_key,
    )
    .map_err(|e| format!("decrypt_stream: {e}"))?;

    println!("decrypted {} → {}", input.display(), output.display());
    Ok(())
}

fn load_private(keys_dir: &Path, key_version: &str) -> Result<PrivateKey, String> {
    let key_path = keys_dir.join(format!("private_key_{key_version}.pem"));
    let path_str = key_path
        .to_str()
        .ok_or_else(|| format!("non-UTF8 key path: {}", key_path.display()))?;
    load_any_private_key(path_str, None).map_err(|e| format!("load private key {path_str}: {e}"))
}

/// Blob binaire en mémoire (utile pour petits secrets / configs, sans format stream).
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

/// Signature asymétrique (RSA-PSS ou ECDSA selon le type de clé).
fn scenario_sign(crypt: &IronCrypt, message: &[u8]) -> Result<(), String> {
    let signature = crypt
        .sign(message)
        .map_err(|e| format!("sign: {e}"))?;
    println!("signature (base64, {} chars)", signature.len());

    let ok = crypt
        .verify(message, &signature)
        .map_err(|e| format!("verify: {e}"))?;
    if !ok {
        return Err("valid signature failed verification".into());
    }
    println!("verify(original) → true");

    // Altération d’un octet du message → la signature ne doit plus matcher.
    let mut tampered = message.to_vec();
    if let Some(b) = tampered.first_mut() {
        *b ^= 0xff;
    }
    match crypt.verify(&tampered, &signature) {
        Ok(true) => return Err("tampered message unexpectedly verified".into()),
        Ok(false) => println!("verify(tampered) → false"),
        Err(e) => println!("verify(tampered) → error (accepted): {e}"),
    }

    println!("sign/verify scenario OK");
    Ok(())
}

/// Rotation de clé : blob chiffré sous v1, re-wrap de la clé symétrique sous v2.
///
/// Le ciphertext (données) ne change pas ; seul `recipient_info` est mis à jour.
fn scenario_rotate(crypt: &IronCrypt, keys_dir: &Path, password: &str) -> Result<(), String> {
    let plaintext = b"data that survives key rotation";
    let json_v1 = crypt
        .encrypt_binary_data(plaintext, password)
        .map_err(|e| format!("encrypt_binary_data(v1): {e}"))?;

    // Génère une nouvelle paire RSA v2 dans le même keystore.
    let (priv_v2, pub_v2) =
        generate_rsa_keys(2048).map_err(|e| format!("generate_rsa_keys(v2): {e}"))?;
    let priv_path = keys_dir.join("private_key_v2.pem");
    let pub_path = keys_dir.join("public_key_v2.pem");
    save_keys_to_files(
        &priv_v2,
        &pub_v2,
        priv_path.to_str().unwrap_or_default(),
        pub_path.to_str().unwrap_or_default(),
        None,
    )
    .map_err(|e| format!("save_keys_to_files(v2): {e}"))?;

    let new_public = PublicKey::Rsa(pub_v2);
    let json_v2 = crypt
        .re_encrypt_data(&json_v1, &new_public, "v2")
        .map_err(|e| format!("re_encrypt_data: {e}"))?;

    // `decrypt_binary_data` lit la version dans le JSON et charge private_key_v2.pem.
    let recovered = crypt
        .decrypt_binary_data(&json_v2, password)
        .map_err(|e| format!("decrypt_binary_data(v2): {e}"))?;
    if recovered != plaintext {
        return Err("rotated blob plaintext mismatch".into());
    }

    // L’ancienne clé v1 ne doit plus pouvoir déchiffrer l’enveloppe v2.
    // (On force un chargement v1 en restaurant recipient_info serait artificiel ;
    //  ici on vérifie surtout que v2 fonctionne de bout en bout.)
    println!("key rotation v1 → v2 OK");
    Ok(())
}

/// Politique de mot de passe : un mot faible doit être rejeté avant tout chiffrement.
fn scenario_criteria() -> Result<(), String> {
    let criteria = PasswordCriteria::default();

    // Trop court / trop simple pour les defaults IronCrypt.
    match criteria.validate("abc") {
        Ok(()) => return Err("weak password unexpectedly accepted by PasswordCriteria".into()),
        Err(e) => println!("weak password rejected as expected: {e}"),
    }

    criteria
        .validate("LabStr0ng!Pass99")
        .map_err(|e| format!("strong password rejected: {e}"))?;
    println!("strong password accepted by PasswordCriteria");
    Ok(())
}

/// Intégrité AEAD : flip d’un caractère du ciphertext base64 → échec attendu.
fn scenario_negative(crypt: &IronCrypt, password: &str) -> Result<(), String> {
    let json = crypt
        .encrypt_binary_data(b"tamper-me", password)
        .map_err(|e| format!("encrypt_binary_data: {e}"))?;

    let mut ed: EncryptedData =
        serde_json::from_str(&json).map_err(|e| format!("parse EncryptedData: {e}"))?;

    // Altération minimale au milieu de la chaîne base64.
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
