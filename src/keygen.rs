use std::path::PathBuf;

use clap::{App, AppSettings, Arg, SubCommand};

use temsdns::replication::digest_hex;
use temsdns::replication::keygen::{
    generate_key, key_fingerprint, verify_key_files, write_new_key_file, DEFAULT_KEY_BYTES,
    MIN_RECOMMENDED_KEY_BYTES,
};

fn main() {
    let matches = App::new("temsdns-keygen")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Philippe TEMESI")
        .about("Génère et vérifie les clés partagées de réplication temsdns")
        .setting(AppSettings::SubcommandRequiredElseHelp)
        .subcommand(
            SubCommand::with_name("generate")
                .about("Génère une clé aléatoire de 32 octets dans un fichier en mode 0600")
                .arg(
                    Arg::with_name("output")
                        .short("o")
                        .long("output")
                        .value_name("FILE")
                        .help(
                            "Fichier de clé à créer (ex: /etc/temsdns/replication-secondary-1.key)",
                        )
                        .required(true)
                        .takes_value(true),
                )
                .arg(
                    Arg::with_name("force")
                        .long("force")
                        .help("Écrase un fichier de clé existant (écriture atomique)"),
                )
                .arg(
                    Arg::with_name("key-id")
                        .long("key-id")
                        .value_name("ID")
                        .help(
                            "Identifiant de clé suggéré (défaut: année-mois courant, ex: 2026-12)",
                        )
                        .takes_value(true),
                )
                .arg(
                    Arg::with_name("peer")
                        .long("peer")
                        .value_name("NAME")
                        .help("Nom de la section [replication-slave \"nom\"] maître à afficher")
                        .default_value("secondary-1")
                        .takes_value(true),
                )
                .arg(
                    Arg::with_name("security")
                        .long("security")
                        .value_name("key|both")
                        .help("Mode de sécurité à afficher dans les extraits (key ou both)")
                        .default_value("both")
                        .takes_value(true),
                )
                .arg(
                    Arg::with_name("no-encrypt").long("no-encrypt").help(
                        "Afficher encrypt = false dans les extraits (trame authentifiée HMAC)",
                    ),
                )
                .arg(
                    Arg::with_name("slave-key-file")
                        .long("slave-key-file")
                        .value_name("FILE")
                        .help("Chemin de destination de la clé sur l'esclave à afficher")
                        .default_value("/etc/temsdns/replication-master.key")
                        .takes_value(true),
                ),
        )
        .subcommand(
            SubCommand::with_name("verify")
                .about("Vérifie que plusieurs key-files contiennent la même clé, sans l'afficher")
                .arg(
                    Arg::with_name("files")
                        .value_name("FILE")
                        .help("Fichiers de clé à comparer (au moins deux)")
                        .required(true)
                        .multiple(true)
                        .min_values(2),
                ),
        )
        .get_matches();

    let result = match matches.subcommand() {
        ("generate", Some(sub)) => run_generate(sub),
        ("verify", Some(sub)) => run_verify(sub),
        _ => {
            eprintln!("Commande inconnue");
            std::process::exit(2);
        }
    };

    if let Err(error) = result {
        eprintln!("Erreur: {}", error);
        std::process::exit(1);
    }
}

fn run_generate(matches: &clap::ArgMatches) -> Result<(), String> {
    let output = PathBuf::from(matches.value_of("output").unwrap_or_default());
    let force = matches.is_present("force");
    let peer = matches.value_of("peer").unwrap_or("secondary-1").trim();
    if peer.is_empty() {
        return Err("Le nom du pair (--peer) ne doit pas être vide".to_string());
    }
    let security = matches
        .value_of("security")
        .unwrap_or("both")
        .trim()
        .to_ascii_lowercase();
    if security != "key" && security != "both" {
        return Err(format!(
            "Mode de sécurité invalide '{}' (attendu: key ou both)",
            security
        ));
    }
    let encrypt = !matches.is_present("no-encrypt");
    let key_id = matches
        .value_of("key-id")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(String::from)
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m").to_string());
    let slave_key_file = matches
        .value_of("slave-key-file")
        .unwrap_or("/etc/temsdns/replication-master.key")
        .trim();
    if slave_key_file.is_empty() {
        return Err("Le chemin --slave-key-file ne doit pas être vide".to_string());
    }

    let key = generate_key()?;
    write_new_key_file(&output, &key, force)?;
    let fingerprint = key_fingerprint(&key);

    println!("Clé de réplication générée.");
    println!("  Fichier   : {}", output.display());
    println!("  Taille    : {} octets aléatoires", DEFAULT_KEY_BYTES);
    println!("  Empreinte : {}", digest_hex(&fingerprint));
    println!("  key-id    : {}", key_id);
    println!(
        "  Note      : {}+ octets aléatoires recommandés, fichier en permissions 0600.",
        MIN_RECOMMENDED_KEY_BYTES
    );
    println!();
    println!("Extrait configuration MAÎTRE :");
    println!("[replication-slave \"{}\"]", peer);
    println!("security = {}", security);
    println!("encrypt = {}", if encrypt { "true" } else { "false" });
    println!("key-id = \"{}\"", key_id);
    println!("key-file = {}", output.display());
    println!();
    println!(
        "Extrait configuration ESCLAVE (copier la clé par un canal sûr vers {} puis chmod 600) :",
        slave_key_file
    );
    println!("[replication]");
    println!("security = {}", security);
    println!("encrypt = {}", if encrypt { "true" } else { "false" });
    println!("key-id = \"{}\"", key_id);
    println!("key-file = {}", slave_key_file);
    Ok(())
}

fn run_verify(matches: &clap::ArgMatches) -> Result<(), String> {
    let files: Vec<PathBuf> = matches
        .values_of("files")
        .map(|values| values.map(PathBuf::from).collect())
        .unwrap_or_default();
    let verification = verify_key_files(&files)?;

    for file in &verification.files {
        let mode = file
            .mode
            .map(|mode| format!("{:04o}", mode))
            .unwrap_or_else(|| "n/a".to_string());
        println!(
            "{}: {} octet(s) utiles, empreinte {}, permissions {}",
            file.path.display(),
            file.key_bytes,
            file.fingerprint_hex(),
            mode
        );
    }
    for warning in &verification.warnings {
        println!("Avertissement: {}", warning);
    }

    if verification.all_equal {
        println!(
            "OK: les {} fichiers contiennent la même clé.",
            verification.files.len()
        );
        Ok(())
    } else {
        Err("les fichiers ne contiennent pas la même clé".to_string())
    }
}
