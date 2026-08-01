# ironcrypt-lab

Application **consommateur** d’[IronCrypt](https://github.com/teamflp/ironcrypt) pour valider l’API avant publication sur crates.io.

Ce dépôt n’est **pas** IronCrypt : il dépend du crate comme le ferait un utilisateur réel.

## Prérequis

- Rust stable (≥ 1.85 recommandé)
- Clone local d’IronCrypt **à côté** de ce dépôt :

```text
rust/
├── ironcrypt/        # bibliothèque
└── ironcrypt-lab/    # ce projet
```

## Installation rapide

```sh
cd ironcrypt-lab
cp ironcrypt.toml.example ironcrypt.toml   # optionnel
cargo run -- all
```

## Scénarios

| Commande | Ce qu’elle vérifie |
|----------|--------------------|
| `cargo run -- password` | `encrypt_password` / `verify_password` + refus mauvais mdp + pas de fuite `$argon2` |
| `cargo run -- file roundtrip` | `encrypt_stream` / `decrypt_stream` (AES-GCM) + refus mauvais mdp |
| `cargo run -- chacha` | même flux avec `ChaCha20Poly1305` |
| `cargo run -- signed-file` | stream chiffré **et** signé (verifying_key) |
| `cargo run -- blob` | `encrypt_binary_data` / `decrypt_binary_data` |
| `cargo run -- sign` | `sign` / `verify` + refus message altéré |
| `cargo run -- rotate` | `re_encrypt_data` v1 → v2 puis déchiffrement |
| `cargo run -- criteria` | `PasswordCriteria::validate` (faible vs fort) |
| `cargo run -- negative` | ciphertext JSON altéré → déchiffrement rejeté |
| `cargo run -- all` | tous les scénarios dans un workspace temporaire |

Options globales :

```sh
cargo run -- --keys-dir .lab/keys --config ironcrypt.toml all
```

## Dépendance IronCrypt

Aujourd’hui (phase 1 — développement local) :

```toml
ironcrypt = { path = "../ironcrypt", default-features = false }
```

Phases suivantes (à activer quand prêt) :

```toml
# Phase 2 — commit / tag git
# ironcrypt = { git = "https://github.com/teamflp/ironcrypt.git", rev = "…" , default-features = false }

# Phase 3 — crates.io
# ironcrypt = { version = "0.1", default-features = false }
```

`default-features = false` est volontaire : un consumer lib n’a pas besoin de `cli` / `daemon` / `cloud`.

## Artefacts locaux

Ignorés par git :

- `.lab/` — clés générées, fichiers d’essai
- `ironcrypt.toml` — config locale
- `target/`

## Critères de « prêt pour crates.io »

Avant de publier IronCrypt :

1. `cargo run -- all` passe sur la dernière version du crate
2. Aucune feature `full`/`cli` n’est requise pour ces scénarios
3. La doc publique du crate suffit à écrire ce lab sans lire le code source (idéal)

## Licence

MIT — même esprit qu’IronCrypt. Ce dépôt n’est pas publié sur crates.io (`publish = false`).
