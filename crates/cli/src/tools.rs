//! Generator, Watchtower, import/export and secrets automation commands.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use clap::Args;
use serde_json::json;
use twosecret_core::generator::{GeneratorKind, GeneratorOptions};
use twosecret_core::import::{self, ImportFormat};
use twosecret_core::secret_ref;
use twosecret_core::strength::estimate;
use twosecret_core::watchtower::{self, IssueKind};

use crate::context::{confirm, prompt_secret, Ctx};
use crate::output::print_json;
use crate::ExportFormat;

#[derive(Args)]
pub struct GenerateArgs {
    /// Number of characters.
    #[arg(long, short, default_value_t = 20)]
    length: usize,
    /// Generate a memorable passphrase with this many words.
    #[arg(long, conflicts_with = "pin")]
    words: Option<usize>,
    /// Generate a numeric PIN with this many digits.
    #[arg(long)]
    pin: Option<usize>,
    #[arg(long)]
    no_uppercase: bool,
    #[arg(long)]
    no_lowercase: bool,
    #[arg(long)]
    no_digits: bool,
    #[arg(long)]
    no_symbols: bool,
    /// Avoid look-alike characters (l, 1, O, 0, …).
    #[arg(long)]
    avoid_ambiguous: bool,
    /// Word separator for passphrases.
    #[arg(long, default_value = "-")]
    separator: String,
    /// Capitalise passphrase words.
    #[arg(long)]
    capitalize: bool,
    /// Add a digit to a passphrase.
    #[arg(long)]
    number: bool,
    /// How many to generate.
    #[arg(long, short, default_value_t = 1)]
    count: usize,
}

pub fn generate(ctx: &Ctx, a: GenerateArgs) -> Result<()> {
    let opts = GeneratorOptions {
        kind: if a.pin.is_some() {
            GeneratorKind::Pin
        } else if a.words.is_some() {
            GeneratorKind::Memorable
        } else {
            GeneratorKind::Random
        },
        length: a.length,
        words: a.words.unwrap_or(5),
        pin_length: a.pin.unwrap_or(6),
        lowercase: !a.no_lowercase,
        uppercase: !a.no_uppercase,
        digits: !a.no_digits,
        symbols: !a.no_symbols,
        avoid_ambiguous: a.avoid_ambiguous,
        separator: a.separator,
        capitalize: a.capitalize,
        include_number: a.number,
    };
    let values: Vec<String> = (0..a.count.clamp(1, 1000)).map(|_| opts.generate()).collect();
    if ctx.json {
        print_json(&json!({"values": values, "entropy_bits": opts.entropy_bits().round()}));
    } else {
        for v in values {
            println!("{v}");
        }
        if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
            eprintln!("({} bits of entropy)", opts.entropy_bits().round());
        }
    }
    Ok(())
}

pub fn strength(ctx: &Ctx, password: Option<String>) -> Result<()> {
    let pw = match password {
        Some(p) => p,
        None => {
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                prompt_secret("Password: ")?
            } else {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)?;
                s.trim_end_matches(['\r', '\n']).to_string()
            }
        }
    };
    let s = estimate(&pw, &[]);
    if ctx.json {
        print_json(&s);
    } else {
        println!("{} ({}/4)", s.level.label(), s.level.score());
        println!("~{:.0} bits, offline cracking time: {}", s.bits, s.crack_time);
        if let Some(w) = &s.warning {
            println!("warning: {w}");
        }
        for sug in &s.suggestions {
            println!("tip: {sug}");
        }
    }
    Ok(())
}

pub fn watchtower(ctx: &Ctx, breach_check: bool) -> Result<()> {
    let mut session = ctx.unlock()?;
    ctx.refresh(&mut session)?;
    let breached = if breach_check {
        eprintln!("Checking passwords against Have I Been Pwned (only hash prefixes are sent)…");
        ctx.block_on(twosecret_client::breach_check(&session))?
    } else {
        HashMap::new()
    };
    let report = watchtower::analyze(session.all_items(), &breached, None);
    if ctx.json {
        print_json(&report);
        return Ok(());
    }
    println!("Watchtower score: {}/1000 ({})", report.score, report.rating().replace('_', " "));
    println!(
        "{} items checked, {} passwords{}",
        report.items_checked,
        report.passwords_checked,
        if breach_check { ", breach check done" } else { " (add --breach-check to check for breaches)" }
    );
    for kind in IssueKind::ALL {
        let issues = report.of_kind(kind);
        if issues.is_empty() {
            continue;
        }
        println!("\n{} ({})", kind.title(), issues.len());
        for i in issues {
            println!("  • {} – {}", i.title, i.detail);
        }
    }
    if report.issues.is_empty() {
        println!("\nNo problems found. 🎉");
    }
    if !report.ignored.is_empty() {
        println!("\nIgnored ({}; show again with --unignore ITEM KIND)", report.ignored.len());
        for i in &report.ignored {
            let reason = session
                .item(&i.item_id)
                .and_then(|item| item.ignored_issues.iter().find(|x| x.kind == i.kind))
                .map(|x| x.reason.as_str())
                .filter(|r| !r.is_empty())
                .map(|r| format!(" (\"{r}\")"))
                .unwrap_or_default();
            println!("  • {} – {}: {}{reason}", i.title, i.kind.id(), i.detail);
        }
    }
    Ok(())
}

fn issue_kind(kind: &str) -> Result<IssueKind> {
    IssueKind::parse(kind).ok_or_else(|| {
        let kinds: Vec<&str> = IssueKind::ALL.iter().filter(|k| k.can_ignore()).map(|k| k.id()).collect();
        anyhow!("unknown warning '{kind}'; use one of: {}", kinds.join(", "))
    })
}

/// `2secret watchtower --ignore ITEM KIND [--reason …]`
pub fn ignore_issue(ctx: &Ctx, item: &str, kind: &str, reason: Option<&str>) -> Result<()> {
    let kind = issue_kind(kind)?;
    let mut session = ctx.unlock()?;
    let found = crate::items::find(&session, item, None)?;
    let (id, title) = (found.id.clone(), found.title.clone());
    session.ignore_issue(&id, kind, reason.unwrap_or(""))?;
    ctx.after_write(&mut session)?;
    eprintln!(
        "Watchtower ignores '{}' for '{title}' (on all devices). Undo with: 2secret watchtower --unignore {} {}",
        kind.id(),
        &id[..8],
        kind.id()
    );
    Ok(())
}

/// `2secret watchtower --unignore ITEM KIND`
pub fn unignore_issue(ctx: &Ctx, item: &str, kind: &str) -> Result<()> {
    let kind = issue_kind(kind)?;
    let mut session = ctx.unlock()?;
    let found = crate::items::find(&session, item, None)?;
    let (id, title) = (found.id.clone(), found.title.clone());
    session.unignore_issue(&id, kind)?;
    ctx.after_write(&mut session)?;
    eprintln!("Watchtower shows '{}' for '{title}' again.", kind.id());
    Ok(())
}

pub fn import(ctx: &Ctx, file: &Path, format: Option<String>, vault: Option<String>) -> Result<()> {
    let data = std::fs::read(file)?;
    let filename = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let format = match format {
        Some(f) => ImportFormat::parse(&f).ok_or_else(|| anyhow!("unknown format '{f}'"))?,
        None => {
            import::detect(filename, &data).ok_or_else(|| anyhow!("could not detect the file format; pass --format"))?
        }
    };
    let mut session = ctx.unlock()?;
    let text = String::from_utf8_lossy(&data[..data.len().min(4096)]).to_string();
    let password = if format == ImportFormat::TwoSecret && twosecret_core::crypto::PasswordEnvelope::is_envelope(&text)
    {
        Some(prompt_secret("Export password: ")?)
    } else {
        None
    };
    let result = import::import(&data, format, password.as_deref())?;
    for w in &result.warnings {
        eprintln!("warning: {w}");
    }
    let found = result.item_count();
    let summary = session.import(result, vault.as_deref())?;
    ctx.after_write(&mut session)?;
    if ctx.json {
        print_json(&summary);
    } else {
        eprintln!(
            "Imported {} of {found} items ({} duplicates skipped, {} vaults created) from {}.",
            summary.imported,
            summary.skipped_duplicates,
            summary.vaults_created,
            format.name()
        );
        eprintln!("Remember to securely delete the unencrypted export file: {}", file.display());
    }
    Ok(())
}

pub fn export(ctx: &Ctx, file: &Path, format: ExportFormat, vaults: &[String], include_trash: bool) -> Result<()> {
    if file.exists() {
        bail!("{} already exists", file.display());
    }
    let session = ctx.unlock()?;
    let ids: Option<Vec<String>> = if vaults.is_empty() {
        None
    } else {
        Some(vaults.iter().map(|v| session.find_vault(v).map(|v| v.id)).collect::<Result<_, _>>()?)
    };
    let data = session.export(ids.as_deref(), include_trash);
    let content = match format {
        ExportFormat::Encrypted => {
            let pw = prompt_secret("Choose a password for the export: ")?;
            if pw.len() < 8 {
                bail!("use at least 8 characters");
            }
            if prompt_secret("Repeat the password: ")? != pw {
                bail!("the passwords do not match");
            }
            data.to_encrypted(&pw)?
        }
        ExportFormat::Json | ExportFormat::Csv => {
            eprintln!("WARNING: this export contains all your secrets in plain text.");
            if !confirm("Continue?")? {
                bail!("aborted");
            }
            if format == ExportFormat::Json {
                data.to_json()
            } else {
                data.to_csv()?
            }
        }
    };
    write_private(file, content.as_bytes())?;
    eprintln!("Exported {} items to {}.", data.item_count(), file.display());
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)?;
    Ok(())
}

/// `1h`, `12h`, `7d`: seconds.
fn parse_duration(text: &str) -> Result<i64> {
    let text = text.trim().to_lowercase();
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let number: i64 = number.parse().map_err(|_| anyhow!("use a duration like 1h, 1d or 7d"))?;
    let seconds = match unit {
        "h" => number * 3600,
        "d" => number * 86_400,
        _ => bail!("use a duration like 1h, 1d or 7d"),
    };
    if !(3600..=30 * 86_400).contains(&seconds) {
        bail!("a link works from 1 hour up to 30 days");
    }
    Ok(seconds)
}

pub fn share(
    ctx: &Ctx,
    query: &str,
    expires: &str,
    views: Option<u32>,
    password: bool,
    fields: &[String],
    notes: bool,
) -> Result<()> {
    use twosecret_core::item::FieldKind;
    use twosecret_core::share::{self, SharedItem};
    let seconds = parse_duration(expires)?;
    let session = ctx.unlock()?;
    if session.server().is_none() {
        bail!("share links need a sync server; connect this account with `2secret account connect`");
    }
    let item = crate::items::find(&session, query, None)?;
    let wanted = |f: &twosecret_core::item::Field| {
        if fields.is_empty() {
            f.kind != FieldKind::Totp
        } else {
            fields.iter().any(|w| w.eq_ignore_ascii_case(&f.label) || w.eq_ignore_ascii_case(&f.id))
        }
    };
    let shared = SharedItem::from_item(item, |f| f.label.clone(), wanted, notes);
    if shared.fields.is_empty() && shared.notes.is_empty() {
        bail!("nothing to share: the chosen fields are empty");
    }
    let password = if password {
        let first = prompt_secret("Password for the link: ")?;
        if first != prompt_secret("Repeat the password: ")? {
            bail!("the passwords differ");
        }
        Some(first)
    } else {
        None
    };
    let sealed = share::seal(&shared, password.as_deref())?;
    let expires_at = twosecret_core::util::now() + seconds;
    let link = ctx.block_on(twosecret_client::publish_share(
        &session,
        &sealed,
        &item.title,
        expires_at,
        views,
        password.is_some(),
    ))?;
    if ctx.json {
        print_json(&json!({ "id": sealed.id, "link": link, "expires_at": expires_at, "views": views }));
    } else {
        println!("{link}");
        let expires = twosecret_core::util::format_timestamp(expires_at);
        match views {
            Some(1) => eprintln!("Anyone with this link can open it once, until {expires}."),
            Some(v) => eprintln!("Anyone with this link can open it {v} times, until {expires}."),
            None => eprintln!("Anyone with this link can open it until {expires}."),
        }
    }
    Ok(())
}

pub fn shares(ctx: &Ctx, revoke: Option<&str>) -> Result<()> {
    let session = ctx.unlock()?;
    if session.server().is_none() {
        bail!("share links need a sync server");
    }
    if let Some(id) = revoke {
        ctx.block_on(twosecret_client::revoke_share_link(&session, id))?;
        eprintln!("Revoked.");
        return Ok(());
    }
    let links = ctx.block_on(twosecret_client::share_links(&session))?;
    if ctx.json {
        let list: Vec<_> = links
            .iter()
            .map(|l| json!({ "id": l.id, "label": l.label, "created_at": l.created_at, "expires_at": l.expires_at, "views_left": l.views_left, "password": l.password }))
            .collect();
        print_json(&list);
        return Ok(());
    }
    if links.is_empty() {
        eprintln!("No share links.");
    }
    for l in links {
        let views = match l.views_left {
            Some(1) => "1 view left".into(),
            Some(v) => format!("{v} views left"),
            None => "no view limit".into(),
        };
        let expires = twosecret_core::util::format_timestamp(l.expires_at);
        println!("{}  {}  expires {expires}, {views}{}", l.id, l.label, if l.password { ", password" } else { "" });
    }
    Ok(())
}

pub fn sync(ctx: &Ctx) -> Result<()> {
    if ctx.offline {
        bail!("--offline was given");
    }
    let mut session = ctx.unlock()?;
    let in_folders = session.profile().vaults.iter().any(|v| v.location.is_folder());
    if session.server().is_none() && !in_folders {
        bail!("this is a local-only account; connect it with `2secret account connect`");
    }
    let report = match session.server() {
        Some(_) => Some(ctx.block_on(twosecret_client::sync(&mut session))?),
        None => None,
    };
    ctx.save(&session)?;
    // Before: a vault that moved away is gone afterwards.
    let names: HashMap<String, String> = session.vaults().into_iter().map(|v| (v.id, v.name)).collect();
    let folders = ctx.block_on(twosecret_client::folder::sync_folders(&mut session))?;
    ctx.save(&session)?;
    if ctx.json {
        let folders: Vec<serde_json::Value> = folders
            .iter()
            .map(|o| match &o.result {
                Ok(r) => serde_json::json!({"vault_id": o.vault_id, "report": r, "waiting": o.waiting}),
                Err(e) => serde_json::json!({"vault_id": o.vault_id, "error": e.to_string()}),
            })
            .collect();
        print_json(&serde_json::json!({"server": report, "folders": folders}));
        return Ok(());
    }
    if let Some(report) = report {
        eprintln!(
            "Synced: {} uploaded, {} downloaded, {} deleted, {} conflicts resolved.",
            report.uploaded, report.downloaded, report.deleted, report.conflicts
        );
    }
    for o in &folders {
        let name = names.get(&o.vault_id).cloned().unwrap_or(o.vault_id.clone());
        match &o.result {
            Ok(r) if r.moved.is_some() => {
                eprintln!(
                    "Folder vault '{name}': moved to {}.",
                    r.moved.as_ref().map(|m| m.to.to_string()).unwrap_or_default()
                )
            }
            Ok(r) => {
                let waiting =
                    if o.waiting > 0 { format!(", {} files still downloading", o.waiting) } else { String::new() };
                eprintln!(
                    "Folder vault '{name}': {} in, {} deleted, {} written{waiting}.",
                    r.downloaded, r.deleted, r.written
                )
            }
            Err(e) => eprintln!("Folder vault '{name}': {e}"),
        }
    }
    Ok(())
}

pub fn read(ctx: &Ctx, reference: &str, no_newline: bool) -> Result<()> {
    let mut session = ctx.unlock()?;
    ctx.refresh(&mut session)?;
    let value = secret_ref::resolve(&session, reference)?;
    let mut out = std::io::stdout().lock();
    out.write_all(value.as_bytes())?;
    if !no_newline {
        out.write_all(b"\n")?;
    }
    Ok(())
}

pub fn inject(ctx: &Ctx, input: Option<PathBuf>, output: Option<PathBuf>) -> Result<()> {
    let template = match &input {
        Some(p) => std::fs::read_to_string(p)?,
        None => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
    };
    let mut session = ctx.unlock()?;
    ctx.refresh(&mut session)?;
    let result = secret_ref::inject(&session, &template)?;
    match output {
        Some(p) => {
            if p.exists() {
                std::fs::remove_file(&p)?;
            }
            write_private(&p, result.as_bytes())?;
        }
        None => std::io::stdout().write_all(result.as_bytes())?,
    }
    Ok(())
}

fn parse_env_file(path: &Path) -> Result<Vec<(String, String)>> {
    let text = std::fs::read_to_string(path)?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (k, v) = line.split_once('=').ok_or_else(|| anyhow!("{}:{}: expected KEY=value", path.display(), n + 1))?;
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(v);
        out.push((k.trim().to_string(), v.to_string()));
    }
    Ok(out)
}

pub fn run_command(ctx: &Ctx, env_files: &[PathBuf], command: &[String]) -> Result<()> {
    let mut vars: Vec<(String, String)> = Vec::new();
    for f in env_files {
        vars.extend(parse_env_file(f)?);
    }
    let needs_secrets = vars.iter().any(|(_, v)| secret_ref::is_reference(v))
        || std::env::vars().any(|(_, v)| secret_ref::is_reference(&v));
    let mut cmd = std::process::Command::new(&command[0]);
    cmd.args(&command[1..]);
    if needs_secrets {
        let mut session = ctx.unlock()?;
        ctx.refresh(&mut session)?;
        for (k, v) in std::env::vars() {
            if secret_ref::is_reference(&v) {
                cmd.env(k, &*secret_ref::resolve(&session, &v)?);
            }
        }
        for (k, v) in &vars {
            if secret_ref::is_reference(v) {
                cmd.env(k, &*secret_ref::resolve(&session, v)?);
            } else {
                cmd.env(k, v);
            }
        }
    } else {
        for (k, v) in &vars {
            cmd.env(k, v);
        }
    }
    cmd.env_remove("TWOSECRET_PASSWORD");
    let status = cmd.status().map_err(|e| anyhow!("could not run '{}': {e}", command[0]))?;
    std::process::exit(status.code().unwrap_or(1));
}
