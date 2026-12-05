use std::path::Path;
use std::process::Output;

use crate::sq::{ImportKind, ImportPreview, Result, Sq, path_text, save, save_if_ready, signature_counts};

#[cxx::bridge(namespace = "pgp")]
mod ffi{
    enum KeyProfile{
        Curve25519,
        Rsa4096,
        PostQuantumHybrid,
        NistP256,
        NistP521,
        PostQuantumHybridCompact,
    }

    enum ImportMode{
        Certificate,
        SecretKey,
        Revocation,
    }

    struct Identity{
        name: String,
        authenticated: bool,
    }

    struct ManagedIdentity{
        name: String,
        revoked: bool,
    }

    struct KeyEntry{
        fingerprint: String,
        identities: Vec<Identity>,
        valid_from: String,
        valid_to: String,
        expires_on: String,
        status: String,
        encryption_block: String,
        personal: bool,
        revoked: bool,
    }

    struct Recipient{
        fingerprint: String,
        identity: String,
    }

    struct OutputFile{
        path: String,
        replace: bool,
    }

    struct KeyOperation{
        needs_passphrase: bool,
        text: String,
        signature_summary: String,
        signature_details: String,
    }

    struct FileVerification{
        fully_verified: bool,
        summary: String,
        details: String,
    }

    struct SequoiaDetails{
        version: String,
        key_store: String,
        certificate_store: String,
    }

    unsafe extern "C++" {
        include!("src/desktop.h");

        #[cxx_name = "runDesktop"]
        fn run_desktop()-> i32;
    }

    extern "Rust" {
        type ImportPreview;

        fn sigil_version()-> String;
        fn sigil_icon()-> &'static [u8];
        fn sequoia_details()-> SequoiaDetails;
        fn list_keys()-> Result<Vec<KeyEntry>>;
        fn inspect_key(fingerprint: &str)-> Result<String>;
        fn inspect_certifications(fingerprint: &str)-> Result<String>;
        fn preview_key_file(path: &str, mode: ImportMode)-> Result<Box<ImportPreview>>;
        fn preview_pasted_certificate(certificate: &str)-> Result<Box<ImportPreview>>;
        fn import_summary(preview: &ImportPreview)-> &str;
        fn includes_secret_keys(preview: &ImportPreview)-> bool;
        fn includes_revocations(preview: &ImportPreview)-> bool;
        fn import_reviewed_keys(preview: &ImportPreview)-> Result<()>;
        fn generate_key(name: &str, email: &str, profile: KeyProfile, expiry: &str, password: &str)-> Result<()>;
        fn export_certificate(fingerprint: &str, output: &OutputFile)-> Result<()>;
        fn passphrase_uses_pinentry(fingerprint: &str)-> Result<bool>;
        fn change_passphrase(fingerprint: &str, current_password: &str, new_password: &str, pinentry: bool)-> Result<KeyOperation>;
        fn backup_key(fingerprint: &str, current_password: &str, backup_password: &str, output: &OutputFile)-> Result<KeyOperation>;
        fn change_expiry(fingerprint: &str, expiry: &str, password: &str)-> Result<KeyOperation>;
        fn personal_identities(fingerprint: &str)-> Result<Vec<ManagedIdentity>>;
        fn add_identity(fingerprint: &str, name: &str, email: &str, password: &str)-> Result<KeyOperation>;
        fn revoke_identity(fingerprint: &str, identity: &str, password: &str)-> Result<KeyOperation>;
        fn revoke_key(fingerprint: &str, reason: &str, message: &str, password: &str)-> Result<KeyOperation>;
        fn delete_key(fingerprint: &str, personal: bool)-> Result<()>;
        fn save_recovery_revocation(fingerprint: &str, output: &OutputFile)-> Result<()>;
        fn link_identity(fingerprint: &str, identity: &str)-> Result<()>;
        fn verified_locally(fingerprint: &str)-> Result<Vec<String>>;
        fn retract_contact_identity(fingerprint: &str, identity: &str)-> Result<bool>;
        fn encrypt_text(text: &str, recipients: &[Recipient], signer: &str, password: &str)-> Result<KeyOperation>;
        fn decrypt_text(ciphertext: &str, password: &str)-> Result<KeyOperation>;
        fn encrypt_file(file: &str, recipients: &[Recipient], signer: &str, password: &str, output: &OutputFile)-> Result<KeyOperation>;
        fn decrypt_file(file: &str, password: &str, output: &OutputFile)-> Result<KeyOperation>;
        fn sign_file(file: &str, signer: &str, password: &str, output: &OutputFile)-> Result<KeyOperation>;
        fn verify_signature(file: &str, signature: &str)-> Result<FileVerification>;
    }
}

pub use ffi::run_desktop;

fn sigil_version()-> String{
    env!("CARGO_PKG_VERSION").into()
}

fn sigil_icon()-> &'static [u8]{
    include_bytes!("org.pgptool.Sigil.png")
}

fn sequoia_details()-> ffi::SequoiaDetails{
    let sq = Sq::new();
    let version = sq.version();
    let (key_store, certificate_store) = sq.store_paths().unwrap_or_default();
    ffi::SequoiaDetails{version, key_store, certificate_store}
}

fn list_keys()-> Result<Vec<ffi::KeyEntry>>{
    Ok(Sq::new().list()?.into_iter().map(|key| ffi::KeyEntry{
        encryption_block: key.encryption_block().unwrap_or_default().into(),
        revoked: key.is_revoked(),
        valid_to: key.valid_to().to_owned(),
        expires_on: key.expires_on,
        fingerprint: key.fingerprint,
        identities: key.identities.into_iter().map(|identity| ffi::Identity{
            name: identity.name,
            authenticated: identity.authenticated,
        }).collect(),
        valid_from: key.valid_from,
        status: key.status,
        personal: key.personal,
    }).collect())
}

fn inspect_key(fingerprint: &str)-> Result<String>{
    Sq::new().inspect_certificate(fingerprint)
}

fn inspect_certifications(fingerprint: &str)-> Result<String>{
    Sq::new().inspect_certifications(fingerprint)
}

fn preview_key_file(path: &str, mode: ffi::ImportMode)-> Result<Box<ImportPreview>>{
    let kind = match mode{
        ffi::ImportMode::Certificate => ImportKind::Certificate,
        ffi::ImportMode::SecretKey => ImportKind::SecretKey,
        ffi::ImportMode::Revocation => ImportKind::Revocation,
        _ => return Err("Unsupported import type.".into()),
    };
    Sq::new().preview_import_file(Path::new(path), kind).map(Box::new)
}

fn preview_pasted_certificate(certificate: &str)-> Result<Box<ImportPreview>>{
    Sq::new().preview_import(certificate.as_bytes().to_vec(), ImportKind::Certificate).map(Box::new)
}

fn import_summary(preview: &ImportPreview)-> &str{
    &preview.summary
}

fn includes_secret_keys(preview: &ImportPreview)-> bool{
    preview.includes_secrets
}

fn includes_revocations(preview: &ImportPreview)-> bool{
    preview.includes_revocations
}

fn import_reviewed_keys(preview: &ImportPreview)-> Result<()>{
    Sq::new().import_preview(preview)
}

fn generate_key(name: &str, email: &str, profile: ffi::KeyProfile, expiry: &str, password: &str)-> Result<()>{
    if name.trim().is_empty(){
        return Err("Enter a name for the key.".into());
    }
    let (suite, format) = match profile{
        ffi::KeyProfile::Curve25519 => ("cv25519", "rfc4880"),
        ffi::KeyProfile::Rsa4096 => ("rsa4k", "rfc4880"),
        ffi::KeyProfile::PostQuantumHybrid => ("mldsa87-ed448", "rfc9580"),
        ffi::KeyProfile::NistP256 => ("nistp256", "rfc4880"),
        ffi::KeyProfile::NistP521 => ("nistp521", "rfc4880"),
        ffi::KeyProfile::PostQuantumHybridCompact => ("mldsa65-ed25519", "rfc9580"),
        _ => return Err("Choose a supported key type.".into()),
    };
    Sq::new().generate(name.trim(), email.trim(), suite, format, expiry.trim(), password)
}

fn export_certificate(fingerprint: &str, output: &ffi::OutputFile)-> Result<()>{
    save_output(output, None, |path| {
        Sq::new().run(&["cert", "export", "--cert", fingerprint, "--output", path], None, None)?;
        Ok(())
    })
}

fn key_operation(needs_passphrase: bool)-> ffi::KeyOperation{
    ffi::KeyOperation{needs_passphrase, text: String::new(),
        signature_summary: String::new(), signature_details: String::new()}
}

fn passphrase_uses_pinentry(fingerprint: &str)-> Result<bool>{
    Sq::new().passphrase_uses_pinentry(fingerprint)
}

fn change_passphrase(fingerprint: &str, current_password: &str, new_password: &str, pinentry: bool)-> Result<ffi::KeyOperation>{
    let result = Sq::new().change_passphrase(fingerprint, current_password, new_password, pinentry)?;
    Ok(key_operation(result.is_none()))
}

fn backup_key(fingerprint: &str, current_password: &str, backup_password: &str, output: &ffi::OutputFile)-> Result<ffi::KeyOperation>{
    let destination = output_destination(output, None)?;
    let result = save_if_ready(destination, output.replace, |path| {
        Sq::new().backup(fingerprint, current_password, backup_password, path)
    })?;
    Ok(key_operation(result.is_none()))
}

fn change_expiry(fingerprint: &str, expiry: &str, password: &str)-> Result<ffi::KeyOperation>{
    let sq = Sq::new();
    let result = sq.run(&["key", "expire", "--cert", fingerprint, "--expiration", expiry.trim()],
        None, Some(password));
    let result = sq.unlock_attempt(result, password, Some(fingerprint))?;
    Ok(key_operation(result.is_none()))
}

fn personal_identities(fingerprint: &str)-> Result<Vec<ffi::ManagedIdentity>>{
    Ok(Sq::new().personal_key_identities(fingerprint)?.into_iter().map(|identity| ffi::ManagedIdentity{
        name: identity.name,
        revoked: identity.revoked,
    }).collect())
}

fn add_identity(fingerprint: &str, name: &str, email: &str, password: &str)-> Result<ffi::KeyOperation>{
    let result = Sq::new().add_key_identity(fingerprint, name, email, password)?;
    Ok(key_operation(result.is_none()))
}

fn revoke_identity(fingerprint: &str, identity: &str, password: &str)-> Result<ffi::KeyOperation>{
    let result = Sq::new().revoke_key_identity(fingerprint, identity, password)?;
    Ok(key_operation(result.is_none()))
}

fn revoke_key(fingerprint: &str, reason: &str, message: &str, password: &str)-> Result<ffi::KeyOperation>{
    let sq = Sq::new();
    let revocation = sq.run(&["key", "revoke", "--cert", fingerprint, "--reason", reason,
        "--message", message, "--output", "-"], None, Some(password));
    let Some(revocation) = sq.unlock_attempt(revocation, password, Some(fingerprint))? else{
        return Ok(key_operation(true));
    };
    if revocation.stdout.is_empty(){
        return Err("sq did not produce a revocation certificate.".into());
    }
    sq.run(&["cert", "import", "-"], Some(&revocation.stdout), None)?;
    Ok(key_operation(false))
}

fn delete_key(fingerprint: &str, personal: bool)-> Result<()>{
    Sq::new().delete_key(fingerprint, personal)
}

fn save_recovery_revocation(fingerprint: &str, output: &ffi::OutputFile)-> Result<()>{
    save_output(output, None, |path| {
        Sq::new().copy_recovery_revocation(fingerprint, Path::new(path))
    })
}

fn link_identity(fingerprint: &str, identity: &str)-> Result<()>{
    Sq::new().link_identity(fingerprint, identity)
}

fn verified_locally(fingerprint: &str)-> Result<Vec<String>>{
    Sq::new().verified_locally(fingerprint)
}

fn retract_contact_identity(fingerprint: &str, identity: &str)-> Result<bool>{
    Sq::new().retract_contact_identity(fingerprint, identity)
}

fn encrypt_text(text: &str, recipients: &[ffi::Recipient], signer: &str, password: &str)-> Result<ffi::KeyOperation>{
    let signer = (!signer.is_empty()).then_some((signer, password));
    let sq = Sq::new();
    let output = sq.encrypt(&recipient_bindings(recipients), None, Some(text.as_bytes()), None, signer);
    let Some(output) = sq.unlock_attempt(output, password, signer.map(|(fingerprint, _)| fingerprint))? else{
        return Ok(key_operation(true));
    };
    let mut result = key_operation(false);
    result.text = String::from_utf8(output.stdout).map_err(|_| "sq returned an invalid armored message.".to_owned())?;
    Ok(result)
}

fn decrypt_text(ciphertext: &str, password: &str)-> Result<ffi::KeyOperation>{
    let output = Sq::new().decrypt(None, Some(ciphertext.as_bytes()), None, password)?;
    decryption_result(output)
}

fn encrypt_file(file: &str, recipients: &[ffi::Recipient], signer: &str, password: &str, output: &ffi::OutputFile)-> Result<ffi::KeyOperation>{
    let recipients = recipient_bindings(recipients);
    let signer = (!signer.is_empty()).then_some((signer, password));
    let destination = output_destination(output, Some(file))?;
    let result = save_if_ready(destination, output.replace, |path| {
        let sq = Sq::new();
        let result = sq.encrypt(&recipients, Some(Path::new(file)), None, Some(path), signer);
        sq.unlock_attempt(result, password, signer.map(|(fingerprint, _)| fingerprint))
    })?;
    Ok(key_operation(result.is_none()))
}

fn decrypt_file(file: &str, password: &str, output: &ffi::OutputFile)-> Result<ffi::KeyOperation>{
    let destination = output_destination(output, Some(file))?;
    let result = save_if_ready(destination, output.replace, |path| {
        Sq::new().decrypt(Some(Path::new(file)), None, Some(path), password)
    })?;
    decryption_result(result)
}

fn decryption_result(output: Option<Output>)-> Result<ffi::KeyOperation>{
    let Some(output) = output else{
        return Ok(key_operation(true));
    };
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "The decrypted data is not UTF-8 text. Use file decryption.".to_owned())?;
    let diagnostics = String::from_utf8_lossy(&output.stderr);
    let counts = diagnostics.lines().rfind(|line| !line.trim().is_empty()).and_then(signature_counts)
        .map(|counts| (counts.authenticated, counts.unauthenticated, counts.uncheckable.saturating_add(counts.bad)));
    if counts==Some((0, 0, 0)){
        return Ok(ffi::KeyOperation{needs_passphrase: false, text,
            signature_summary: "Message is unsigned.".into(), signature_details: String::new()});
    }
    let summary = match counts{
        Some((authenticated, unauthenticated, unchecked)) => {
            let mut lines = Vec::new();
            match authenticated{
                0 => {}
                1 => lines.push("Valid signature. Signer identity verified.".into()),
                count => lines.push(format!("{count} valid signatures from verified signers.")),
            }
            match unauthenticated{
                0 => {}
                1 => lines.push("Valid signature. Signer identity unverified.".into()),
                count => lines.push(format!("{count} valid signatures from unverified signers.")),
            }
            match unchecked{
                0 => {}
                1 => lines.push("Sequoia could not verify the signature.".into()),
                count => lines.push(format!("Sequoia could not verify {count} signatures.")),
            }
            lines.join("\n")
        }
        None => "Sequoia did not report a readable signature status.".into(),
    };
    Ok(ffi::KeyOperation{needs_passphrase: false, text, signature_summary: summary,
        signature_details: diagnostics.trim().to_owned()})
}

fn sign_file(file: &str, signer: &str, password: &str, output: &ffi::OutputFile)-> Result<ffi::KeyOperation>{
    let destination = output_destination(output, Some(file))?;
    let result = save_if_ready(destination, output.replace, |path| {
        let sq = Sq::new();
        let result = sq.run(&["sign", "--signer", signer, "--signature-file", path_text(path)?, "--", file],
            None, Some(password));
        sq.unlock_attempt(result, password, Some(signer))
    })?;
    Ok(key_operation(result.is_none()))
}

fn verify_signature(file: &str, signature: &str)-> Result<ffi::FileVerification>{
    let result = Sq::new().verify_file(file, signature)?;
    Ok(ffi::FileVerification{fully_verified: result.fully_verified, summary: result.summary, details: result.details})
}

fn recipient_bindings(recipients: &[ffi::Recipient])-> Vec<(String, String)>{
    recipients.iter().map(|recipient| (recipient.fingerprint.clone(), recipient.identity.clone())).collect()
}

fn save_output(output: &ffi::OutputFile, input: Option<&str>, write: impl FnOnce(&str)-> Result<()>)-> Result<()>{
    let destination = output_destination(output, input)?;
    save(destination, output.replace, |path| write(path_text(path)?))
}

fn output_destination<'a>(output: &'a ffi::OutputFile, input: Option<&str>)-> Result<&'a Path>{
    let destination = Path::new(&output.path);
    if let Ok(existing) = destination.symlink_metadata(){
        if !existing.is_file(){
            return Err("Choose a regular file or a new filename.".into());
        }
        if let Some(input) = input
            && let (Ok(input), Ok(destination)) = (Path::new(input).canonicalize(), destination.canonicalize())
            && input==destination{
            return Err("Choose a different destination to preserve the input file.".into());
        }
    }
    Ok(destination)
}
