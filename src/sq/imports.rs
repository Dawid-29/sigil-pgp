use super::{Key, Result, Sq, is_fingerprint};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

const INSPECT: &[&str] = &["--key-store", "none", "--cert-store", "none", "inspect"];
const DETACHED_BUNDLE: &str = "Import each detached revocation as a separate file.";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImportKind{
    Certificate,
    SecretKey,
    Revocation,
}

pub struct ImportPreview{
    input: Vec<u8>,
    kind: ImportKind,
    pub summary: String,
    pub includes_secrets: bool,
    pub includes_revocations: bool,
}

struct PreviewEntry<'a>{
    kind: ImportKind,
    fingerprint: &'a str,
    identities: Vec<&'a str>,
    created: Option<&'a str>,
    expires: Option<&'a str>,
    revoked: bool,
    detached: bool,
}

impl Sq{
    pub fn preview_import_file(&self, path: &Path, kind: ImportKind)-> Result<ImportPreview>{
        let file_error = |error| format!("Could not read the import file: {error}");
        if !fs::metadata(path).map_err(file_error)?.is_file(){
            return Err("Choose a regular OpenPGP file to import.".into());
        }
        self.preview_import(fs::read(path).map_err(file_error)?, kind)
    }

    pub fn preview_import(&self, input: Vec<u8>, kind: ImportKind)-> Result<ImportPreview>{
        if input.is_empty(){
            return Err("There is no OpenPGP data to import.".into());
        }
        let report = self.run(&[INSPECT, &["-"]].concat(), Some(&input), None)?;
        let report = String::from_utf8_lossy(&report.stdout);
        let entries = parse_preview(&report)?;
        if entries.len()>1 && entries.iter().any(|entry| entry.detached){
            return Err(DETACHED_BUNDLE.into());
        }
        // The general inspector can stop after a valid block followed by corrupt armor.
        // Certificate mode also checks that it can parse the entire certificate bundle.
        if entries.iter().all(|entry| !entry.detached){
            let bundle = self.run(&[INSPECT, &["--cert-file", "-"]].concat(), Some(&input), None)?;
            let bundle = String::from_utf8_lossy(&bundle.stdout);
            let expected: BTreeSet<_> = entries.iter().map(|entry| entry.fingerprint).collect();
            let listed: BTreeSet<_> = bundle.lines().filter_map(|line| line.trim().strip_prefix("Fingerprint: ")).collect();
            if expected!=listed{
                return Err("Sequoia could not preview every certificate in the import.".into());
            }
        }
        if kind==ImportKind::SecretKey && entries.iter().any(|entry| entry.kind!=ImportKind::SecretKey){
            return Err("Secret-key import needs secret keys throughout the file. Use Import certificate in Contacts for public certificates.".into());
        }
        if kind==ImportKind::Revocation && entries.iter().any(|entry| !entry.revoked){
            return Err("This file contains a certificate without a key revocation. Use Import certificate in Contacts for regular certificates.".into());
        }

        let stored = self.list().unwrap_or_default();
        let summary = entries.iter().map(|entry| entry.describe(&stored)).collect::<Vec<_>>().join("\n\n");
        let includes_secrets = entries.iter().any(|entry| entry.kind==ImportKind::SecretKey);
        let includes_revocations = entries.iter().any(|entry| entry.revoked);
        Ok(ImportPreview{input, kind, summary, includes_secrets, includes_revocations})
    }

    pub fn import_preview(&self, preview: &ImportPreview)-> Result<()>{
        let command = if preview.kind==ImportKind::SecretKey{"key"}else{"cert"};
        self.run(&[command, "import", "-"], Some(&preview.input), None)?;
        Ok(())
    }
}

fn parse_preview(report: &str)-> Result<Vec<PreviewEntry<'_>>>{
    let mut entries = Vec::new();
    let mut lines = report.lines().peekable();
    while let Some(line) = lines.next(){
        let header = line.strip_prefix("-: ").unwrap_or(line);
        let kind = match header{
            "OpenPGP Certificate." => ImportKind::Certificate,
            "Transferable Secret Key." => ImportKind::SecretKey,
            "Revocation Certificate." => ImportKind::Revocation,
            "Revocation Certificates." => return Err(DETACHED_BUNDLE.into()),
            "" | "OpenPGP Keyring." => continue,
            line if line.starts_with("Note: ") => continue,
            _ => return Err("This input contains data that cannot be imported as an OpenPGP certificate, secret key, or revocation.".into()),
        };
        let fields: Vec<_> = std::iter::from_fn(|| lines.next_if(|line| line.is_empty() || line.starts_with(' ')))
            .map(str::trim).collect();
        let primary = || fields.iter().copied().take_while(|line| !line.starts_with("Subkey: ") && !line.starts_with("UserID: "));
        let fingerprint = primary().find_map(|line| line.strip_prefix("Fingerprint: "));
        let detached = fingerprint.is_none() && kind==ImportKind::Revocation;
        let fingerprint = if detached{
            fields.iter().copied().find(|line| {
                matches!(line.len(), 16 | 40 | 64) && line.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        }else{
            fingerprint.filter(|value| is_fingerprint(OsStr::new(value)))
        }.ok_or("Sequoia could not identify an OpenPGP key in this import.")?;
        entries.push(PreviewEntry{
            kind,
            fingerprint,
            identities: fields.iter().filter_map(|line| line.strip_prefix("UserID: ")).collect(),
            created: primary().find_map(|line| line.strip_prefix("Creation time: ")),
            expires: primary().find_map(|line| line.strip_prefix("Expiration time: ")),
            revoked: kind==ImportKind::Revocation || primary().any(|line| line=="Revoked:"),
            detached,
        });
    }
    if entries.is_empty(){
        return Err("There is no OpenPGP certificate, secret key, or revocation to import.".into());
    }
    Ok(entries)
}

impl PreviewEntry<'_>{
    fn describe(&self, stored: &[Key])-> String{
        let existing = stored.iter().find(|key| key.fingerprint.eq_ignore_ascii_case(self.fingerprint));
        let heading = match (self.kind, self.revoked){
            (ImportKind::Revocation, _) => "Key revocation",
            (ImportKind::SecretKey, true) => "Revoked secret key",
            (ImportKind::SecretKey, false) => "Secret key",
            (ImportKind::Certificate, true) => "Revoked public certificate",
            (ImportKind::Certificate, false) => "Public certificate",
        };
        let mut lines = vec![heading.to_owned()];
        let fingerprint_label = if self.detached{"Claimed issuer"}else{"Fingerprint"};
        lines.push(format!("{fingerprint_label}  {}", self.fingerprint));
        for identity in &self.identities{
            lines.push(format!("User ID  {identity}"));
        }
        if let Some(created) = self.created{
            lines.push(format!("Created  {created}"));
        }
        if let Some(expires) = self.expires{
            let date = expires.split_once(" (").map_or(expires, |(date, _)| date);
            lines.push(format!("Expires  {date}"));
        }
        if let Some(key) = existing{
            lines.push(if key.personal{"Personal key already in Sequoia".into()}else{"Public certificate already in Sequoia".into()});
            if self.identities.is_empty(){
                for identity in &key.identities{
                    lines.push(format!("Stored user ID  {}", identity.name));
                }
            }
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn preview_import_leaves_store_untouched_and_imports_the_reviewed_bytes(){
        let temporary = tempfile::tempdir().unwrap();
        let source = Sq{home: Some(temporary.path().join("source")), ..Sq::new()};
        let target = Sq{home: Some(temporary.path().join("target")), ..Sq::new()};
        source.generate("First Fixture", "", "cv25519", "rfc4880", "1y", "").unwrap();
        source.generate("Second Fixture", "", "mldsa87-ed448", "rfc9580", "1y", "test passphrase").unwrap();
        let keys = source.list().unwrap();
        let first = &keys[0].fingerprint;
        let second = &keys[1].fingerprint;
        let public = source.run(&["cert", "export", "--cert", first], None, None).unwrap().stdout;
        let secret = source.run(&["key", "export", "--cert", second], None, None).unwrap().stdout;
        let file = temporary.path().join("mixed.asc");
        fs::write(&file, [&public[..], &secret[..]].concat()).unwrap();

        assert!(target.preview_import_file(&file, ImportKind::SecretKey).is_err());
        assert!(target.preview_import(public.clone(), ImportKind::Revocation).is_err());
        let broken = b"\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nThis is broken data\n-----END PGP PUBLIC KEY BLOCK-----\n";
        assert!(target.preview_import([&public[..], broken].concat(), ImportKind::Certificate).is_err());
        let preview = target.preview_import_file(&file, ImportKind::Certificate).unwrap();
        assert!(preview.includes_secrets && !preview.includes_revocations);
        for value in [first.as_str(), second.as_str(), "First Fixture", "Second Fixture"]{
            assert!(preview.summary.contains(value), "{}", preview.summary);
        }
        assert!(target.list().unwrap().is_empty());
        fs::write(&file, b"new source file contents").unwrap();
        target.import_preview(&preview).unwrap();
        assert_eq!(target.list().unwrap().len(), 2);
        assert!(target.private_keys().unwrap().is_empty());

        let preview = target.preview_import(secret, ImportKind::SecretKey).unwrap();
        assert!(preview.summary.contains("Public certificate already in Sequoia"));
        assert!(target.private_keys().unwrap().is_empty());
        target.import_preview(&preview).unwrap();
        assert_eq!(target.private_keys().unwrap().remove(0).fingerprint, *second);

        let revocation = source.run(&["key", "revoke", "--cert", first, "--reason", "retired", "--message", "", "--output", "-"],
            None, None).unwrap().stdout;
        let preview = target.preview_import(revocation, ImportKind::Revocation).unwrap();
        assert!(preview.includes_revocations && preview.summary.contains("Stored user ID  First Fixture"));
        assert!(!target.list().unwrap().remove(0).is_revoked());
        target.import_preview(&preview).unwrap();
        assert!(target.list().unwrap().remove(0).is_revoked());
    }
}
