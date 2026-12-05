use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sequoia_directories::{Component, Home};
use tempfile::TempPath;

mod imports;
mod verification;
pub use imports::{ImportKind, ImportPreview};
pub use verification::signature_counts;

pub type Result<T> = std::result::Result<T, String>;

const MISSING_CERTIFICATE: &str = "Fingerprint doesn't match any certificate in the cert store";
const PROMPT_DISABLED: &str = "Password prompting is disabled";

#[derive(Clone, Debug)]
pub struct Key{
    pub fingerprint: String,
    pub identities: Vec<Identity>,
    pub valid_from: String,
    pub expires_on: String,
    pub status: String,
    pub personal: bool,
}

impl Key{
    pub fn valid_to(&self)-> &str{
        let expiry = self.expires_on.as_str();
        if let Some(revocation) = self.status.strip_prefix("revoked ").and_then(iso_date){
            return if expiry.is_empty(){revocation}else{expiry.min(revocation)};
        }
        expiry
    }

    pub fn encryption_block(&self)-> Option<&'static str>{
        if self.is_revoked(){
            Some("Revoked")
        }else if self.status.starts_with("expired "){
            Some("Expired")
        }else{
            None
        }
    }

    pub fn is_revoked(&self)-> bool{
        self.status.starts_with("revoked ")
    }
}

#[derive(Clone, Debug)]
pub struct Identity{
    pub name: String,
    pub authenticated: bool,
    pub revoked: bool,
}

struct LocalLink{
    identity: String,
    changed_at: String,
    retracted: bool,
}

#[derive(Clone)]
pub struct Sq{
    program: PathBuf,
    #[cfg(test)]
    home: Option<PathBuf>,
}

impl Sq{
    pub fn new()-> Self{
        Self{program: sq_program(),
            #[cfg(test)]
            home: None,
        }
    }

    pub fn run(&self, args: &[&str], input: Option<&[u8]>, password: Option<&str>)-> Result<Output>{
        let output = self.command_output(args, input, password)?;
        if !output.status.success(){
            return Err(command_error(&output));
        }
        Ok(output)
    }

    pub fn version(&self)-> String{
        // This check also reports older sq versions that cannot run Sigil's CLI commands.
        let Ok(output) = Command::new(&self.program).arg("version").stdin(Stdio::null()).output() else{
            return String::new();
        };
        if !output.status.success(){
            return String::new();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        stdout.lines().chain(stderr.lines()).find_map(|line| {
            line.strip_prefix("sq ")?.split_whitespace().next()
        }).unwrap_or_default().to_owned()
    }

    pub fn store_paths(&self)-> Result<(String, String)>{
        let listing = self.path_listing()?;
        let path = |section| path_from_listing(&listing, section).unwrap_or_default().to_owned();
        Ok((path("key store"), path("certificate store")))
    }

    fn command_output(&self, args: &[&str], input: Option<&[u8]>, password: Option<&str>)-> Result<Output>{
        let secret = password.filter(|value| !value.is_empty()).map(password_file).transpose()?;
        let mut command = Command::new(&self.program);
        command.args(["--cli-version", "1.5.0", "--batch"]);
        #[cfg(test)]
        if let Some(home) = &self.home{
            command.arg("--home").arg(home);
            command.env_remove("SEQUOIA_KEY_STORE").env_remove("SEQUOIA_CERT_STORE")
                .env_remove("PGP_CERT_D").env("GNUPGHOME", home.join("gnupg"));
        }
        if let Some(secret) = &secret{
            command.arg("--password-file").arg(secret.path());
        }
        command.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        command.stdin(if input.is_some(){Stdio::piped()}else{Stdio::null()});
        let mut child = command.spawn().map_err(|error| {
            format!("Could not start sq. Install Sequoia sq 1.5 or later, or set PGP_TOOL_SQ.\n{error}")
        })?;
        let stdin = child.stdin.take();
        let output = thread::scope(|scope| {
            let writer = scope.spawn(move || {
                if let (Some(mut stdin), Some(input)) = (stdin, input){
                    stdin.write_all(input)?;
                }
                Ok::<_, std::io::Error>(())
            });
            let output = child.wait_with_output().map_err(|error| error.to_string())?;
            let written = writer.join().map_err(|_| "Could not write input to sq.".to_owned())?;
            if output.status.success(){
                written.map_err(|error| error.to_string())?;
            }
            Ok::<_, String>(output)
        })?;
        Ok(output)
    }

    pub fn list(&self)-> Result<Vec<Key>>{
        let personal = self.private_keys()?;
        let certificates = self.command_output(&["cert", "list", "--gossip", "--unusable"], None, None)?;
        let listing = String::from_utf8_lossy(&certificates.stdout);
        if !certificates.status.success(){
            let error = command_error(&certificates);
            // sq 1.5 can panic while printing its final hint when the last
            // entry refers to a missing certificate. All rows are already printed.
            #[cfg(windows)]
            let diagnostic = error.replace('\\', "/");
            #[cfg(not(windows))]
            let diagnostic = &error;
            if !(listing.contains(MISSING_CERTIFICATE) && diagnostic.contains("pki/output/concise_human_readable.rs")
                && error.contains("have at least one")){
                return Err(error);
            }
        }
        let mut keys = parse_list(&listing, false);
        for key in personal{
            if let Some(existing) = keys.iter_mut().find(|item| item.fingerprint==key.fingerprint){
                existing.personal = true;
            }else{
                keys.push(key);
            }
        }
        for key in &mut keys{
            key.identities.retain(|identity| !identity.revoked);
        }
        keys.sort_by_key(|key| key.identities.first().map(|id| id.name.to_lowercase()).unwrap_or_default());
        Ok(keys)
    }

    pub fn inspect_certificate(&self, fingerprint: &str)-> Result<String>{
        let output = self.run(&["inspect", "--cert", fingerprint], None, None)?;
        let details = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<_> = details.lines().map(|line| {
            if line.trim_start().starts_with("Certifications: "){
                line.strip_suffix(", use --certifications to list").unwrap_or(line)
            }else{
                line
            }
        }).collect();
        Ok(lines.join("\n"))
    }

    pub fn inspect_certifications(&self, fingerprint: &str)-> Result<String>{
        let records = self.run(&["inspect", "--cert", fingerprint, "--certifications"], None, None)?;
        let records = String::from_utf8_lossy(&records.stdout);
        let paths = match self.run(&["cert", "list", "--gossip", "--unusable", "--show-paths",
            "--cert", fingerprint], None, None){
            Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            Err(error) => format!("Sequoia could not list the trust paths.\n\n{error}"),
        };
        let paths = if paths.is_empty(){"Sequoia did not list any trust paths."}else{paths.as_str()};
        Ok(format!("Trust paths\n\n{paths}\n\nCertification records\n\n{}", records.trim()))
    }

    fn private_keys(&self)-> Result<Vec<Key>>{
        let output = self.run(&["key", "list"], None, None)?;
        Ok(parse_list(&String::from_utf8_lossy(&output.stdout), true))
    }

    pub fn personal_key_identities(&self, fingerprint: &str)-> Result<Vec<Identity>>{
        if !is_fingerprint(OsStr::new(fingerprint)){
            return Err("A full key fingerprint is required to manage identities.".into());
        }
        let output = self.run(&["key", "list", "--cert", fingerprint], None, None)?;
        parse_list(&String::from_utf8_lossy(&output.stdout), true).into_iter()
            .find(|key| key.fingerprint.eq_ignore_ascii_case(fingerprint))
            .map(|key| key.identities)
            .ok_or_else(|| "Select a personal key with secret key material in Sequoia.".into())
    }

    pub fn add_key_identity(&self, fingerprint: &str, name: &str, email: &str, password: &str)-> Result<Option<()>>{
        let identity = match (name.trim(), email.trim()){
            ("", "") => return Err("Enter a name or email address for the identity.".into()),
            (name, "") => format!("--name={name}"),
            ("", email) => format!("--email={email}"),
            (name, email) => format!("--userid={name} <{email}>"),
        };
        self.personal_key_identities(fingerprint)?;
        let result = self.run(&["key", "userid", "add", "--cert", fingerprint, &identity], None, Some(password));
        self.unlock_attempt(result, password, Some(fingerprint)).map(|updated| updated.map(|_| ()))
    }

    pub fn revoke_key_identity(&self, fingerprint: &str, identity: &str, password: &str)-> Result<Option<()>>{
        if !self.personal_key_identities(fingerprint)?.iter().any(|item| item.name==identity && !item.revoked){
            return Err("This identity is already revoked or is missing from the key.".into());
        }
        let result = self.run(&["key", "userid", "revoke", "--cert", fingerprint, &format!("--userid={identity}"),
            "--reason", "retired", "--message", ""], None, Some(password));
        self.unlock_attempt(result, password, Some(fingerprint)).map(|updated| updated.map(|_| ()))
    }

    pub fn delete_key(&self, fingerprint: &str, personal: bool)-> Result<()>{
        if !is_fingerprint(OsStr::new(fingerprint)){
            return Err("A full key fingerprint is required for deletion.".into());
        }
        let store = self.configured_path("certificate store")?.canonicalize()
            .map_err(|error| format!("Could not open the Sequoia certificate store: {error}"))?;
        let lowercase = fingerprint.to_ascii_lowercase();
        let (prefix, suffix) = lowercase.split_at(2);
        let bucket = store.join(prefix);
        let certificate = bucket.join(suffix);

        // pgp-cert-d specifies this path layout and a shared writer lock for updates.
        let lock_path = store.join("writelock");
        if let Ok(metadata) = fs::symlink_metadata(&lock_path)
            && !metadata.is_file(){
            return Err("The Sequoia certificate-store lock is not a regular file.".into());
        }
        let lock = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock_path)
            .map_err(|error| format!("Could not open the Sequoia certificate-store lock: {error}"))?;
        let lock_store = || lock.try_lock().map_err(|error| {
            format!("Could not lock the Sequoia certificate store. Try again after the current update finishes.\n\n{error}")
        });
        let unlock_store = || lock.unlock().map_err(|error| format!("Could not release the certificate-store lock: {error}"));
        let read_certificate = || -> Result<Vec<u8>> {
            let bucket_is_directory = fs::symlink_metadata(&bucket).is_ok_and(|metadata| metadata.is_dir());
            let certificate_is_file = fs::symlink_metadata(&certificate).is_ok_and(|metadata| metadata.is_file());
            if !bucket_is_directory || !certificate_is_file{
                return Err("This certificate is not stored as a regular file in the active Sequoia certificate directory.".into());
            }
            fs::read(&certificate).map_err(|error| format!("Could not read the Sequoia certificate: {error}"))
        };

        // sq list operations can take the writer lock themselves. Compare the bytes
        // after relocking so the deletion applies to the certificate we checked.
        lock_store()?;
        let checked_certificate = read_certificate()?;
        unlock_store()?;
        self.check_deletion(fingerprint, personal)?;
        let confirm_certificate = || -> Result<()> {
            if read_certificate()?!=checked_certificate{
                return Err("The certificate changed in Sequoia. Refresh the key lists and select it again.".into());
            }
            Ok(())
        };
        lock_store()?;
        confirm_certificate()?;

        if personal{
            self.run(&["key", "delete", "--cert", fingerprint], None, None)
                .map_err(|error| format!("Could not finish deleting the private key. The public certificate is still in Sequoia.\n\n{error}"))?;
            unlock_store()?;
            let private_keys = self.private_keys().map_err(|error| {
                format!("Could not check the private key store. The public certificate is still in Sequoia.\n\n{error}")
            })?;
            if private_keys.iter().any(|key| key.fingerprint.eq_ignore_ascii_case(fingerprint)){
                return Err("Sequoia still has private key material for this certificate. The public certificate is still in Sequoia.".into());
            }
            lock_store().and_then(|()| confirm_certificate()).map_err(|error| {
                format!("Private key material was removed. The public certificate could not be removed.\n\n{error}")
            })?;
        }
        fs::remove_file(&certificate).map_err(|error| {
            let prefix = if personal{"Private key material was removed. "}else{""};
            format!("{prefix}Could not remove the public certificate from {}: {error}", store.display())
        })?;
        drop(lock);

        let remaining = self.list().map_err(|error| format!("Could not verify deletion in the Sequoia stores.\n\n{error}"))?;
        if remaining.iter().any(|key| key.fingerprint.eq_ignore_ascii_case(fingerprint)){
            return Err("The certificate or key is still available from another Sequoia store source. Refresh the lists and check the key before retrying.".into());
        }
        Ok(())
    }

    fn check_deletion(&self, fingerprint: &str, personal: bool)-> Result<()>{
        let keys = self.list()?;
        let key = keys.iter().find(|key| key.fingerprint.eq_ignore_ascii_case(fingerprint))
            .ok_or("This key is no longer in Sequoia. Refresh the key lists.")?;
        if personal!=key.personal{
            return Err("The key’s private material has changed in Sequoia. Refresh the key lists and select it again.".into());
        }
        if personal && !key.is_revoked(){
            return Err("Revoke this personal key before deleting it permanently.".into());
        }
        Ok(())
    }

    pub fn generate(&self, name: &str, email: &str, key_type: &str, profile: &str, expiry: &str, password: &str)-> Result<()>{
        let mut args = vec!["key", "generate", "--own-key", "--profile", profile, "--expiration", expiry];
        // Sequoia exposes the NIST curves through its per-purpose algorithm options.
        if matches!(key_type, "nistp256" | "nistp521"){
            args.extend(["--signing-algorithm", key_type, "--encryption-algorithm", key_type]);
        }else{
            args.extend(["--cipher-suite", key_type]);
        }
        let identity;
        if email.is_empty(){
            args.extend(["--name", name]);
        }else{
            identity = format!("{name} <{email}>");
            args.extend(["--userid", &identity]);
        }
        let secret = (!password.is_empty()).then(|| password_file(password)).transpose()?;
        if let Some(file) = &secret{
            args.extend(["--new-password-file", path_text(file.path())?]);
        }else{
            args.push("--without-password");
        }
        self.run(&args, None, None)?;
        Ok(())
    }

    pub fn authenticate(&self, fingerprint: &str, identity: &str)-> Result<()>{
        self.run(&["pki", "authenticate", "--amount", "120", "--cert", fingerprint,
            "--userid", identity], None, None)?;
        Ok(())
    }

    pub fn link_identity(&self, fingerprint: &str, identity: &str)-> Result<()>{
        let links = self.local_links(fingerprint)?;
        if let Some(link) = links.iter().find(|link| link.identity==identity){
            wait_for_next_link_timestamp(link);
        }
        self.run(&["pki", "link", "add", "--cert", fingerprint, &format!("--userid={identity}")], None, None)?;
        Ok(())
    }

    pub fn verified_locally(&self, fingerprint: &str)-> Result<Vec<String>>{
        Ok(self.local_links(fingerprint)?.into_iter().filter(|link| !link.retracted)
            .map(|link| link.identity).collect())
    }

    pub fn retract_contact_identity(&self, fingerprint: &str, identity: &str)-> Result<bool>{
        let links = self.local_links(fingerprint)?;
        let link = links.iter().find(|link| link.identity==identity && !link.retracted)
            .ok_or("There is no active local verification for this identity.")?;
        if self.private_keys()?.iter().any(|key| key.fingerprint.eq_ignore_ascii_case(fingerprint)){
            return Err("Identity verification can only be undone for contacts.".into());
        }
        wait_for_next_link_timestamp(link);
        self.run(&["pki", "link", "retract", "--cert", fingerprint, &format!("--userid={identity}")], None, None)?;
        if self.verified_locally(fingerprint)?.iter().any(|active| active==identity){
            return Err("Sequoia still reports a local verification for this identity. Refresh and try again.".into());
        }
        Ok(self.authenticate(fingerprint, identity).is_ok())
    }

    fn local_links(&self, fingerprint: &str)-> Result<Vec<LocalLink>>{
        if !is_fingerprint(OsStr::new(fingerprint)){
            return Err("A full fingerprint is required to look up local verification.".into());
        }
        let output = self.command_output(&["--verbose", "pki", "link", "list", "--cert", fingerprint], None, None)?;
        if !output.status.success(){
            let details = command_error(&output);
            let never_linked = details.lines().any(|line| {
                line.trim().strip_prefix("because: ").and_then(|cause| cause.split_once(' '))
                    .is_some_and(|(key, reason)| key.eq_ignore_ascii_case(fingerprint) && reason.ends_with(" was never linked"))
            });
            return if never_linked{Ok(Vec::new())}else{Err(details)};
        }
        parse_local_links(&String::from_utf8_lossy(&output.stdout), fingerprint)
    }

    pub fn encrypt(&self, recipients: &[(String, String)], file: Option<&Path>, text: Option<&[u8]>,
        output: Option<&Path>, signer: Option<(&str, &str)>)-> Result<Output>{
        if recipients.is_empty(){
            return Err("Choose at least one verified recipient.".into());
        }
        let mut args = vec!["encrypt"];
        let password = if let Some((fingerprint, password)) = signer{
            args.extend(["--signer", fingerprint]);
            Some(password)
        }else{
            args.push("--without-signature");
            None
        };
        for (fingerprint, identity) in recipients{
            self.authenticate(fingerprint, identity).map_err(|error| {
                self.unavailable_recipient(fingerprint, identity).unwrap_or_else(|| {
                    format!("The identity {identity} could not be authenticated. Verify its fingerprint in the key list.\n\n{error}")
                })
            })?;
            args.extend(["--for", fingerprint]);
        }
        if let Some(output) = output{
            args.extend(["--binary", "--output", path_text(output)?]);
        }
        if let Some(file) = file{
            args.extend(["--", path_text(file)?]);
        }
        self.run(&args, text, password).map_err(|error| {
            recipients.iter().find_map(|(fingerprint, identity)| {
                self.unavailable_recipient(fingerprint, identity)
            }).unwrap_or(error)
        })
    }

    fn unavailable_recipient(&self, fingerprint: &str, identity: &str)-> Option<String>{
        let list = self.run(&["cert", "list", "--gossip", "--unusable", "--cert", fingerprint], None, None).ok()?;
        let keys = parse_list(&String::from_utf8_lossy(&list.stdout), false);
        let reason = keys.iter().find_map(Key::encryption_block)?;
        Some(format!("Cannot encrypt to {identity}. This certificate is {}.", reason.to_lowercase()))
    }

    pub fn decrypt(&self, file: Option<&Path>, input: Option<&[u8]>, output: Option<&Path>, password: &str)-> Result<Option<Output>>{
        // Request diagnostics even if the user's sq configuration suppresses them.
        let mut args = vec!["--verbose", "decrypt"];
        if let Some(output) = output{
            args.extend(["--output", path_text(output)?]);
        }
        if let Some(file) = file{
            args.extend(["--", path_text(file)?]);
        }
        self.unlock_attempt(self.run(&args, input, Some(password)), password, None)
            .map_err(|details| explain_failure(details, &[
                (PROMPT_DISABLED, "Could not unlock this message. Check the passphrase or try again with an intact copy."),
                ("Missing secret key material", "No matching private key is available. Import the recipient’s private key into My Keys."),
                ("Message has been manipulated", "The encrypted data failed its integrity check. Use an intact copy of the encrypted file or message."),
            ]))
    }

    pub fn unlock_attempt<T>(&self, result: Result<T>, password: &str, certificate: Option<&str>)-> Result<Option<T>>{
        let details = match result{
            Ok(value) => return Ok(Some(value)),
            Err(details) => details,
        };
        if details.contains("Operation cancelled <Pinentry>"){
            return Err(details);
        }
        let prompt_disabled = details.lines().any(|line| line.trim().strip_prefix("because: ")==Some(PROMPT_DISABLED));
        let needs_passphrase = prompt_disabled
            || certificate.is_some_and(|fingerprint| self.has_locked_software_key(fingerprint, &details));
        if needs_passphrase && password.is_empty(){
            Ok(None)
        }else if needs_passphrase && certificate.is_some(){
            Err(format!("Could not unlock the key with that passphrase.\n\n{details}"))
        }else{
            Err(details)
        }
    }

    fn has_locked_software_key(&self, certificate: &str, details: &str)-> bool{
        // sq 1.5 reports a locked signing or certification key as missing.
        // Check the reported component in the key store before asking for a passphrase.
        let missing: Vec<_> = details.lines().filter_map(|line| {
            let (_, reference) = line.trim().rsplit_once("No secret key material for ")?;
            let (parent, key) = reference.split_once('/').unwrap_or((reference, reference));
            (parent.eq_ignore_ascii_case(certificate) && is_fingerprint(OsStr::new(key))).then_some(key)
        }).collect();
        if missing.is_empty(){
            return false;
        }
        let Ok(listing) = self.run(&["--verbose", "key", "list", "--cert", certificate], None, None) else{
            return false;
        };
        let listing = String::from_utf8_lossy(&listing.stdout);
        let mut matches_key = false;
        for line in listing.lines().filter_map(|line| line.trim().strip_prefix("- ")){
            if is_fingerprint(OsStr::new(line)){
                matches_key = missing.iter().any(|key| line.eq_ignore_ascii_case(key));
            }else if matches_key && line.starts_with("@softkeys/") && line.ends_with(": available, locked"){
                return true;
            }
        }
        false
    }

    #[cfg(test)]
    pub fn verify_detached(&self, file: &str, signature: &str, fingerprint: &str)-> Result<Output>{
        self.run(&["verify", "--signer", fingerprint, "--signature-file", signature, "--", file], None, None)
            .map_err(|details| explain_failure(details, &[
                ("missing certificate", "The signer’s public certificate is missing. Import it into Contacts and verify the file again."),
                ("Message has been manipulated", "The signature does not match the file. Check that the file and its detached signature belong together."),
                ("Expected a detached signature", "Choose a valid OpenPGP detached signature file."),
            ]))
    }

    pub fn backup(&self, fingerprint: &str, old_password: &str, new_password: &str, output: &Path)-> Result<Option<()>>{
        let secret = password_file(new_password)?;
        let exported = self.run(&["key", "export", "--cert", fingerprint], None, Some(old_password));
        let Some(exported) = self.unlock_attempt(exported, old_password, Some(fingerprint))? else{
            return Ok(None);
        };
        let saved = self.run(&["key", "password", "--cert-file", "-", "--new-password-file",
            path_text(secret.path())?, "--output", path_text(output)?], Some(&exported.stdout), Some(old_password));
        self.unlock_attempt(saved, old_password, Some(fingerprint)).map(|result| result.map(|_| ()))
    }

    pub fn passphrase_uses_pinentry(&self, fingerprint: &str)-> Result<bool>{
        if !is_fingerprint(OsStr::new(fingerprint)){
            return Err("A full fingerprint is required to change a passphrase.".into());
        }
        let output = self.run(&["--verbose", "key", "list", "--cert", fingerprint], None, None)?;
        let listing = String::from_utf8_lossy(&output.stdout);
        if !listing.lines().any(|line| line.strip_prefix(" - ")
            .is_some_and(|key| key.eq_ignore_ascii_case(fingerprint))){
            return Err("Select a personal key that is available in Sequoia.".into());
        }
        let mut software = false;
        let mut agent = false;
        for location in listing.lines().filter_map(|line| line.trim().strip_prefix("- @")){
            if location.starts_with("softkeys/"){
                software = true;
            }else if location.starts_with("gpg-agent/"){
                agent = true;
            }else{
                return Err("Use the device or key manager that protects this key to change its passphrase.".into());
            }
        }
        match (software, agent){
            (true, false) => Ok(false),
            (false, true) => Ok(true),
            (true, true) => Err("Sequoia and GnuPG both hold secret material for this key. Change the passphrase for each copy in its own key manager.".into()),
            (false, false) => Err("No supported private key is available for this certificate.".into()),
        }
    }

    pub fn change_passphrase(&self, fingerprint: &str, current: &str, new: &str, pinentry: bool)-> Result<Option<()>>{
        if self.passphrase_uses_pinentry(fingerprint)?!=pinentry{
            return Err("The key’s storage changed. Open Change passphrase again.".into());
        }
        if pinentry{
            let result = self.command_output(&["--verbose", "key", "password", "--cert", fingerprint], None, None)?;
            if result.status.success(){
                return Ok(Some(()));
            }
            let details = command_error(&result);
            let changed = [&result.stdout, &result.stderr].iter().any(|stream| {
                String::from_utf8_lossy(stream).lines().any(|line| line.starts_with("Changed password for "))
            });
            return Err(if changed{
                format!("Pinentry changed some key components before the operation stopped.\n\n{details}")
            }else{
                details
            });
        }

        let secret = password_file(new)?;
        let export_args = ["key", "export", "--cert", fingerprint];
        let original = self.run(&export_args, None, None)?;
        // The file form unlocks every component before creating the updated key.
        // Keep both copies in memory and import only after all components are ready.
        let updated = self.run(&["key", "password", "--cert-file", "-", "--new-password-file",
            path_text(secret.path())?, "--output", "-"], Some(&original.stdout), Some(current));
        let Some(updated) = self.unlock_attempt(updated, current, Some(fingerprint))? else{
            return Ok(None);
        };
        if self.run(&export_args, None, None)?.stdout!=original.stdout{
            return Err("The key changed in Sequoia during the passphrase update. Try again.".into());
        }
        self.run(&["key", "import", "-"], Some(&updated.stdout), None)?;
        Ok(Some(()))
    }

    pub fn copy_recovery_revocation(&self, fingerprint: &str, output: &Path)-> Result<()>{
        if !is_fingerprint(OsStr::new(fingerprint)){
            return Err("A full key fingerprint is required to save an emergency revocation file.".into());
        }
        let home = self.configured_path("home directory")?;
        if !home.is_absolute(){
            return Err("Could not locate the active Sequoia home directory.".into());
        }
        let home = Home::new(home).map_err(|error| format!("Could not open the Sequoia home directory: {error}"))?;
        let source = home.data_dir(Component::Other("revocation-certificates".into()))
            .join(format!("{}-revocation.pgp", fingerprint.to_ascii_uppercase()));
        fs::copy(&source, output).map_err(|error| {
            if error.kind()==std::io::ErrorKind::NotFound && !source.exists(){
                format!("No emergency revocation file was found for this key in {}.", source.display())
            }else{
                format!("Could not copy the emergency revocation file from {}: {error}", source.display())
            }
        })?;
        Ok(())
    }

    fn path_listing(&self)-> Result<String>{
        let paths = self.run(&["config", "inspect", "paths"], None, None)?;
        Ok(String::from_utf8_lossy(&paths.stdout).into_owned())
    }

    fn configured_path(&self, section: &str)-> Result<PathBuf>{
        path_from_listing(&self.path_listing()?, section).map(PathBuf::from)
            .ok_or_else(|| format!("Could not locate the Sequoia {section}."))
    }
}

fn path_from_listing<'a>(listing: &'a str, section: &str)-> Option<&'a str>{
    let heading = format!(" - {section}");
    let mut lines = listing.lines();
    lines.find(|line| *line==heading).and_then(|_| lines.next())
        .and_then(|line| line.strip_prefix("   - "))
        .filter(|path| !path.is_empty() && !path.contains('\u{fffd}'))
}

fn parse_local_links(listing: &str, fingerprint: &str)-> Result<Vec<LocalLink>>{
    let mut links = Vec::new();
    for block in listing.split("\n\n"){
        let mut lines = block.lines();
        let Some(key) = lines.next().and_then(|line| line.strip_prefix(" - ┌ ")) else{
            continue;
        };
        if !key.eq_ignore_ascii_case(fingerprint){
            continue;
        }
        let identity = lines.next().and_then(|line| line.strip_prefix("   └ "))
            .ok_or("Could not read the locally verified identity from Sequoia.")?;
        let mut changed_at = None;
        let mut retracted = false;
        for line in lines{
            if let Some(timestamp) = line.strip_prefix("     - created at "){
                changed_at = Some(timestamp);
            }
            retracted |= line=="     - link was retracted";
        }
        let changed_at = changed_at.ok_or("Could not read the local verification timestamp from Sequoia.")?;
        links.push(LocalLink{identity: identity.into(), changed_at: changed_at.into(), retracted});
    }
    if links.is_empty(){
        return Err("Could not read the local verification records from Sequoia.".into());
    }
    Ok(links)
}

fn wait_for_next_link_timestamp(link: &LocalLink){
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else{
        return;
    };
    let seconds = now.as_secs() % 86400;
    let clock = format!(" {:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60);
    // Sequoia's link signatures use whole seconds. A new link with the
    // same timestamp can tie with its retraction and leave it authenticated.
    if link.changed_at.ends_with(&clock){
        thread::sleep(Duration::from_secs(1) - Duration::from_nanos(u64::from(now.subsec_nanos())));
    }
}

fn command_error(output: &Output)-> String{
    let error = String::from_utf8_lossy(&output.stderr);
    if error.trim().is_empty(){
        format!("sq exited with {}.", output.status)
    }else{
        error.trim().to_owned()
    }
}

fn explain_failure(details: String, explanations: &[(&str, &str)])-> String{
    if let Some((_, message)) = explanations.iter().find(|(pattern, _)| details.contains(pattern)){
        format!("{message}\n\n{details}")
    }else{
        details
    }
}

fn sq_program()-> PathBuf{
    if let Some(program) = std::env::var_os("PGP_TOOL_SQ"){
        return PathBuf::from(program);
    }
    #[cfg(target_os = "linux")]
    if let Ok(executable) = std::env::current_exe(){
        let bundled = executable.with_file_name("sq");
        let installed = std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|directory| directory.join("sq").is_file())
        });
        if bundled.is_file() && !installed{
            return bundled;
        }
    }
    #[cfg(windows)]
    {
        if let Ok(executable) = std::env::current_exe(){
            let bundled = executable.with_file_name("sq.exe");
            if bundled.is_file(){
                return bundled;
            }
        }
        return PathBuf::from("sq.exe");
    }
    #[cfg(not(windows))]
    PathBuf::from("sq")
}

#[cfg(target_os = "linux")]
struct PasswordFile{
    _file: fs::File,
    path: PathBuf,
}

#[cfg(target_os = "linux")]
impl PasswordFile{
    fn path(&self)-> &Path{
        &self.path
    }
}

#[cfg(not(target_os = "linux"))]
type PasswordFile = tempfile::NamedTempFile;

fn password_file(password: &str)-> Result<PasswordFile>{
    if password.is_empty(){
        return Err("Enter a passphrase.".into());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;

        // Unlink the owner-only file before writing any secret bytes. sq can still
        // open the file through this process's descriptor while the handle is live.
        let (mut file, name) = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o600))
            .tempfile_in("/dev/shm").map_err(|error| error.to_string())?.into_parts();
        name.close().map_err(|error| error.to_string())?;
        file.write_all(password.as_bytes()).map_err(|error| error.to_string())?;
        let path = PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()));
        Ok(PasswordFile{_file: file, path})
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut file = PasswordFile::new().map_err(|error| error.to_string())?;
        file.write_all(password.as_bytes()).map_err(|error| error.to_string())?;
        Ok(file)
    }
}

pub fn path_text(path: &Path)-> Result<&str>{
    path.to_str().ok_or_else(|| format!("This file path cannot be represented as UTF-8: {}", path.display()))
}

pub fn save(destination: &Path, replace: bool, operation: impl FnOnce(&Path)-> Result<()>)-> Result<()>{
    save_if_ready(destination, replace, |path| operation(path).map(Some)).map(|_| ())
}

pub fn save_if_ready<T>(destination: &Path, replace: bool, operation: impl FnOnce(&Path)-> Result<Option<T>>)-> Result<Option<T>>{
    let parent = destination.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut staging = tempfile::Builder::new();
    staging.prefix(".pgp-tool-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staging.permissions(fs::Permissions::from_mode(0o700));
    }
    let directory = staging.tempdir_in(parent)
        .map_err(|error| format!("Could not prepare output: {error}"))?;
    let output = directory.path().join("result");
    let Some(value) = operation(&output)? else{
        return Ok(None);
    };
    let metadata = output.symlink_metadata()
        .map_err(|error| format!("Could not read the completed output: {error}"))?;
    if !metadata.is_file(){
        return Err("Sequoia did not produce a regular output file.".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&output, fs::Permissions::from_mode(0o600)).map_err(|error| error.to_string())?;
    }
    let output = TempPath::try_from_path(output).map_err(|error| error.to_string())?;
    let result = if replace{
        output.persist(destination)
    }else{
        output.persist_noclobber(destination)
    };
    result.map_err(|error| format!("Could not save {}: {}", destination.display(), error.error))?;
    Ok(Some(value))
}

fn parse_list(text: &str, personal: bool)-> Vec<Key>{
    let mut keys: Vec<Key> = Vec::new();
    let mut in_user_ids = false;
    for line in text.lines(){
        if let Some(fingerprint) = line.strip_prefix(" - ").filter(|value| is_fingerprint(OsStr::new(value))){
            keys.push(Key{fingerprint: fingerprint.into(), identities: Vec::new(), valid_from: String::new(),
                expires_on: String::new(), status: String::new(), personal});
            in_user_ids = false;
        }else if let Some(key) = keys.last_mut(){
            if let Some(value) = line.strip_prefix("   - "){
                if !personal && value==MISSING_CERTIFICATE{
                    keys.pop();
                    continue;
                }
                in_user_ids = personal && value=="user IDs:";
                if personal && let Some(identity) = value.strip_prefix("user ID: "){
                    key.identities.push(parse_personal_identity(identity));
                }
                if let Some(created) = value.strip_prefix("created ").and_then(iso_date){
                    key.valid_from = created.into();
                }
                if let Some(expiration) = value.strip_prefix("will expire ").or_else(|| value.strip_prefix("expired ")){
                    if let Some(date) = iso_date(expiration){
                        key.expires_on = date.into();
                    }
                    if !key.status.starts_with("revoked "){
                        key.status = value.into();
                    }
                }
                if value.starts_with("revoked "){
                    key.status = value.into();
                }
                if let Some(identity) = value.strip_prefix('[').and_then(|value| value.split_once("] ")){
                    let status = identity.0.trim();
                    key.identities.push(Identity{name: identity.1.into(), authenticated: status=="✓", revoked: status=="revoked"});
                }
            }else if in_user_ids && let Some(identity) = line.strip_prefix("     - "){
                key.identities.push(parse_personal_identity(identity));
            }
        }
    }
    // sq also lists its internal trust certificates. They have no creation line.
    if !personal{
        keys.retain(|key| !key.valid_from.is_empty() || !key.identities.iter().any(|id|
            id.name=="Local Trust Root" || id.name.starts_with("Generated on ")
            || id.name.starts_with("Imported from ") || id.name.starts_with("Downloaded from ")));
    }
    keys
}

fn parse_personal_identity(identity: &str)-> Identity{
    let revoked = identity.ends_with(" revoked");
    let identity = identity.strip_suffix(" revoked").unwrap_or(identity);
    let authenticated = !revoked && identity.ends_with(" (authenticated)");
    let name = identity.strip_suffix(" (authenticated)").or_else(|| identity.strip_suffix(" (UNAUTHENTICATED)"))
        .unwrap_or(identity);
    Identity{name: name.into(), authenticated, revoked}
}

fn iso_date(text: &str)-> Option<&str>{
    let date = text.get(..10)?;
    date.bytes().enumerate().all(|(index, byte)| {
        if index==4 || index==7{byte==b'-'}else{byte.is_ascii_digit()}
    }).then_some(date)
}

fn is_fingerprint(value: &OsStr)-> bool{
    value.to_str().is_some_and(|text| matches!(text.len(), 40|64)
        && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[cfg(test)]
mod deletion;

#[cfg(test)]
mod interop;

#[cfg(test)]
mod tests{
    use super::*;
    use std::fs;

    #[test]
    fn listing_keeps_validity_dates_and_revocation(){
        let certificates = parse_list(concat!(
            " - 0123456789ABCDEF0123456789ABCDEF01234567\n",
            "   - created 2024-02-29 16:03:21 UTC\n",
            "   - revoked 2026-10-11 11:07:44 UTC, Key material has been compromised\n",
            "   - will expire 2027-06-01T03:25:00Z\n",
            "   - [    ✓    ] Alice Example <alice@example.org>\n",
            " - 89ABCDEF0123456789ABCDEF0123456789ABCDEF\n",
            "   - created 2024-01-02 00:00:00 UTC\n",
            "   - expired 2025-01-02T00:00:00Z\n",
            "   - [   0/120 ] Bob Example <bob@example.org>\n",
        ), false);
        assert_eq!(certificates[0].valid_from, "2024-02-29");
        assert_eq!(certificates[0].valid_to(), "2026-10-11");
        assert_eq!(certificates[0].encryption_block(), Some("Revoked"));
        assert!(certificates[0].identities[0].authenticated);
        assert_eq!(certificates[1].valid_to(), "2025-01-02");
        assert_eq!(certificates[1].encryption_block(), Some("Expired"));

        let personal = parse_list(concat!(
            " - 0123456789ABCDEF0123456789ABCDEF01234567\n",
            "   - user IDs:\n",
            "     - Alice Example <alice@example.org> (authenticated)\n",
            "   - created 2024-02-29 16:03:21 UTC\n",
            "   - 89ABCDEF0123456789ABCDEF0123456789ABCDEF\n",
            "     - will expire 2027-06-01T03:25:00Z\n",
        ), true);
        assert_eq!(personal[0].identities.len(), 1);
        assert_eq!(personal[0].valid_from, "2024-02-29");
        assert_eq!(personal[0].valid_to(), "");
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn personal_identities_can_be_added_and_revoked_with_the_same_key(){
        let temporary = tempfile::tempdir().unwrap();
        let owner = Sq{home: Some(temporary.path().join("owner")), ..Sq::new()};
        let contact = Sq{home: Some(temporary.path().join("contact")), ..Sq::new()};
        let password = "identity fixture passphrase";
        let original = "Original Fixture";
        let email_id = "<new@example.org>";
        let combined = "Work Fixture <work@example.org>";
        owner.generate(original, "", "cv25519", "rfc4880", "2y", password).unwrap();
        let fingerprint = owner.private_keys().unwrap().remove(0).fingerprint;
        let identities = || owner.personal_key_identities(&fingerprint).unwrap();
        let initial = identities();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].name, original);
        assert!(owner.add_key_identity(&fingerprint, "", "", password).is_err());
        assert!(owner.add_key_identity(&fingerprint, "", "new@example.org", "").unwrap().is_none());
        assert!(owner.add_key_identity(&fingerprint, "", "new@example.org", "incorrect").is_err());
        assert_eq!(identities().len(), 1);
        assert!(owner.add_key_identity(&fingerprint, "", "new@example.org", password).unwrap().is_some());
        assert!(owner.add_key_identity(&fingerprint, "Work Fixture", "work@example.org", password).unwrap().is_some());
        assert!(owner.add_key_identity(&fingerprint, "Work Fixture", "work@example.org", password).is_err());
        assert!(owner.revoke_key_identity(&fingerprint, "Unknown Fixture", password).is_err());
        assert!(owner.revoke_key_identity(&fingerprint, original, "").unwrap().is_none());
        assert!(identities().iter().all(|identity| !identity.revoked));
        assert!(owner.revoke_key_identity(&fingerprint, original, password).unwrap().is_some());
        assert!(owner.revoke_key_identity(&fingerprint, original, password).is_err());
        let updated = identities();
        assert_eq!(updated.len(), 3);
        assert!(updated.iter().any(|identity| identity.name==original && identity.revoked));
        let certificate = owner.run(&["cert", "export", "--cert", &fingerprint], None, None).unwrap().stdout;
        contact.run(&["cert", "import", "-"], Some(&certificate), None).unwrap();
        for store in [owner, contact.clone()]{
            let key = store.list().unwrap().into_iter().find(|key| key.fingerprint==fingerprint).unwrap();
            assert!(!key.is_revoked());
            assert_eq!(key.identities.len(), 2);
            assert!(key.identities.iter().any(|identity| identity.name==email_id));
            assert!(key.identities.iter().any(|identity| identity.name==combined));
        }
        assert!(contact.personal_key_identities(&fingerprint).is_err());
    }

    #[test]
    fn save_only_replaces_when_confirmed_and_complete(){
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("test.bin");
        let write_output = |path: &Path| fs::write(path, b"replacement").map_err(|error| error.to_string());
        fs::write(&destination, b"original").unwrap();
        assert!(save(&destination, false, write_output).is_err());
        assert!(save(&destination, true, |path| {
            write_output(path)?;
            Err("Operation did not finish.".into())
        }).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"original");
        save(&destination, true, write_output).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"replacement");
    }

    #[test]
    fn cancelled_or_non_file_output_is_never_published(){
        let directory = tempfile::tempdir().unwrap();
        let existing = directory.path().join("existing");
        let new_file = directory.path().join("new");
        fs::write(&existing, b"keep this output").unwrap();

        let cancelled = save_if_ready::<()>(&existing, true, |staged| {
            fs::write(staged, b"unfinished output").map_err(|error| error.to_string())?;
            Ok(None)
        });
        assert_eq!(cancelled.unwrap(), None);
        assert_eq!(fs::read(&existing).unwrap(), b"keep this output");
        let non_file = save(&new_file, false, |staged| {
            fs::create_dir(staged).map_err(|error| error.to_string())
        });
        assert_eq!(non_file.unwrap_err(), "Sequoia did not produce a regular output file.");
        assert!(!new_file.exists());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn passphrase_file_has_no_name_and_is_released_on_close(){
        use std::os::unix::fs::PermissionsExt;

        let password = password_file("fixture passphrase").unwrap();
        let path = password.path();
        let link = fs::read_link(path).unwrap();
        assert!(link.starts_with("/dev/shm"));
        assert!(link.as_os_str().as_encoded_bytes().ends_with(b" (deleted)"));
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(path).unwrap(), b"fixture passphrase");
        let path = path.to_owned();
        drop(password);
        assert_ne!(fs::read_link(path).ok(), Some(link));
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn change_passphrase_protects_signing_and_decryption_keys(){
        let temporary = tempfile::tempdir().unwrap();
        let plaintext = b"A message encrypted before the passphrase changes.";
        let updated = "new fixture passphrase";
        for (name, current) in [("Protected Fixture", "old fixture passphrase"), ("Unprotected Fixture", "")]{
            let app = Sq{home: Some(temporary.path().join(name)), ..Sq::new()};
            app.generate(name, "", "cv25519", "rfc4880", "2y", current).unwrap();
            let fingerprint = app.private_keys().unwrap().remove(0).fingerprint;
            assert!(!app.passphrase_uses_pinentry(&fingerprint).unwrap());
            let recipients = [(fingerprint.clone(), name.to_owned())];
            let ciphertext = app.encrypt(&recipients, None, Some(plaintext), None, None).unwrap().stdout;
            let sign = |password| app.run(&["sign", "--signer", &fingerprint, "--signature-file", "-", "-"],
                Some(plaintext), Some(password));
            assert!(sign(current).is_ok());
            assert!(app.change_passphrase(&fingerprint, current, "", false).is_err());
            assert!(app.change_passphrase(&fingerprint, current, updated, true).is_err());

            if !current.is_empty(){
                assert!(app.change_passphrase(&fingerprint, "", updated, false).unwrap().is_none());
                assert!(app.change_passphrase(&fingerprint, "incorrect fixture password", updated, false).is_err());
                assert!(sign(current).is_ok());
                let result = app.decrypt(None, Some(&ciphertext), None, current).unwrap().unwrap();
                assert_eq!(result.stdout, plaintext);
            }
            assert!(app.change_passphrase(&fingerprint, current, updated, false).unwrap().is_some());
            assert!(sign(current).is_err());
            assert!(sign(updated).is_ok());
            assert!(app.decrypt(None, Some(&ciphertext), None, current).ok().flatten().is_none());
            let result = app.decrypt(None, Some(&ciphertext), None, updated).unwrap().unwrap();
            assert_eq!(result.stdout, plaintext);
            assert!(app.authenticate(&fingerprint, name).is_ok());
        }
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn certification_details_show_local_known_and_unknown_certifiers(){
        let temporary = tempfile::tempdir().unwrap();
        let app = Sq{home: Some(temporary.path().join("app")), ..Sq::new()};
        let issuer = Sq{home: Some(temporary.path().join("issuer")), ..Sq::new()};
        let peer = Sq{home: Some(temporary.path().join("peer")), ..Sq::new()};
        let issuer_name = "Issuer Fixture";
        let local_identity = "Subject Fixture <subject@example.org>";
        let certified_identity = "Subject Work <work@example.org>";
        issuer.generate(issuer_name, "", "cv25519", "rfc4880", "2y", "").unwrap();
        peer.run(&["key", "generate", "--own-key", "--without-password", "--userid", local_identity,
            "--userid", certified_identity], None, None).unwrap();
        let issuer_fingerprint = issuer.private_keys().unwrap().remove(0).fingerprint;
        let fingerprint = peer.private_keys().unwrap().remove(0).fingerprint;
        let certificate = peer.run(&["cert", "export", "--cert", &fingerprint], None, None).unwrap();
        issuer.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        let certified = issuer.run(&["pki", "vouch", "add", "--certifier", &issuer_fingerprint,
            "--cert", &fingerprint, "--userid", certified_identity, "--output", "-"], None, None).unwrap();
        app.run(&["cert", "import", "-"], Some(&certified.stdout), None).unwrap();
        app.link_identity(&fingerprint, local_identity).unwrap();

        let overview = app.inspect_certificate(&fingerprint).unwrap();
        assert!(overview.contains("Certifications: 1"));
        assert!(!overview.contains("use --certifications"));
        let unknown = app.inspect_certifications(&fingerprint).unwrap();
        let (paths, records) = unknown.split_once("\n\nCertification records\n\n").unwrap();
        assert!(paths.contains("Local Trust Root") && paths.contains(local_identity), "{paths}");
        assert!(!paths.contains(issuer_name), "{paths}");
        assert!(records.contains(&issuer_fingerprint) && records.contains(certified_identity), "{records}");

        let issuer_certificate = issuer.run(&["cert", "export", "--cert", &issuer_fingerprint], None, None).unwrap();
        app.run(&["cert", "import", "-"], Some(&issuer_certificate.stdout), None).unwrap();
        let report = app.inspect_certifications(&fingerprint).unwrap();
        let (paths, _) = report.split_once("\n\nCertification records\n\n").unwrap();
        assert!(paths.contains(issuer_name) && paths.contains(&issuer_fingerprint), "{paths}");
        assert!(app.authenticate(&fingerprint, certified_identity).is_err());
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn undo_removes_one_contact_link_and_respects_other_trust_paths(){
        let temporary = tempfile::tempdir().unwrap();
        let app = Sq{home: Some(temporary.path().join("app")), ..Sq::new()};
        let peer = Sq{home: Some(temporary.path().join("peer")), ..Sq::new()};
        app.generate("Own Fixture", "", "cv25519", "rfc4880", "2y", "").unwrap();
        let own = app.private_keys().unwrap().remove(0).fingerprint;
        assert!(app.retract_contact_identity(&own, "Own Fixture").unwrap_err().contains("only be undone for contacts"));
        assert!(app.authenticate(&own, "Own Fixture").is_ok());

        let primary = "Alex Fixture <alex@example.org>";
        let alternate = "Alex Work <alex@work.example.org>";
        peer.run(&["key", "generate", "--own-key", "--without-password", "--userid", primary,
            "--userid", alternate], None, None).unwrap();
        let fingerprint = peer.private_keys().unwrap().remove(0).fingerprint;
        let certificate = peer.run(&["cert", "export", "--cert", &fingerprint], None, None).unwrap();
        app.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        assert!(app.verified_locally(&fingerprint).unwrap().is_empty());
        assert!(app.retract_contact_identity(&fingerprint, primary).is_err());

        app.link_identity(&fingerprint, primary).unwrap();
        app.link_identity(&fingerprint, alternate).unwrap();
        assert_eq!(app.verified_locally(&fingerprint).unwrap().len(), 2);
        assert!(!app.retract_contact_identity(&fingerprint, primary).unwrap());
        assert_eq!(app.verified_locally(&fingerprint).unwrap(), [alternate]);
        assert!(app.authenticate(&fingerprint, primary).is_err());
        assert!(app.authenticate(&fingerprint, alternate).is_ok());
        let retained = app.list().unwrap().into_iter().find(|key| key.fingerprint==fingerprint).unwrap();
        assert!(!retained.personal);
        assert_eq!(retained.identities.len(), 2);
        assert!(app.encrypt(&[(fingerprint.clone(), primary.into())], None, Some(b"test"), None, None).is_err());
        app.link_identity(&fingerprint, primary).unwrap();
        assert!(app.authenticate(&fingerprint, primary).is_ok());
        assert_eq!(app.verified_locally(&fingerprint).unwrap().len(), 2);

        let certified = app.run(&["pki", "vouch", "add", "--certifier", &own, "--cert",
            &fingerprint, "--userid", primary, "--output", "-"], None, None).unwrap();
        app.run(&["cert", "import", "-"], Some(&certified.stdout), None).unwrap();
        assert!(app.retract_contact_identity(&fingerprint, primary).unwrap());
        assert_eq!(app.verified_locally(&fingerprint).unwrap(), [alternate]);
        assert!(app.authenticate(&fingerprint, primary).is_ok());
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn fedora_shared_store_workflow(){
        let temp = tempfile::tempdir().unwrap();
        let alice = Sq{home: Some(temp.path().join("alice")), ..Sq::new()};
        let bob = Sq{home: Some(temp.path().join("bob")), ..Sq::new()};
        let restore = Sq{home: Some(temp.path().join("restore")), ..Sq::new()};
        alice.generate("Alice Example", "", "cv25519", "rfc4880", "2y", "").unwrap();
        bob.generate("Bob", "bob@example.org", "rsa4k", "rfc4880", "2y", "bob-test-password").unwrap();

        let alice_key = alice.list().unwrap().into_iter().find(|key| key.personal).unwrap();
        let bob_key = bob.list().unwrap().into_iter().find(|key| key.personal).unwrap();
        assert_eq!(alice_key.identities.len(), 1);
        assert_eq!(alice_key.identities[0].name, "Alice Example");
        let bob_details = bob.run(&["inspect", "--cert", &bob_key.fingerprint], None, None).unwrap();
        assert!(String::from_utf8_lossy(&bob_details.stdout).contains("4096 bits"));
        let bob_id = bob_key.identities[0].name.as_str();
        assert_eq!(alice.list().unwrap().len(), 1);
        let certificate = bob.run(&["cert", "export", "--cert", &bob_key.fingerprint], None, None).unwrap();
        let import = alice.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        assert!(import.status.success());

        let imported = alice.list().unwrap().into_iter().find(|key| key.fingerprint==bob_key.fingerprint).unwrap();
        assert!(!imported.personal);
        assert!(imported.identities.iter().all(|identity| !identity.authenticated));
        let recipient = [(bob_key.fingerprint.clone(), bob_id.to_owned())];
        let plaintext = "A first message from Alice.".as_bytes();
        assert!(alice.encrypt(&recipient, None, Some(plaintext), None, None).is_err());

        alice.run(&["pki", "link", "add", "--cert", &bob_key.fingerprint, "--userid", bob_id], None, None).unwrap();
        let encrypted = alice.encrypt(&recipient, None, Some(plaintext), None, None).unwrap().stdout;
        assert!(encrypted.starts_with(b"-----BEGIN PGP MESSAGE-----"));
        let wrong_password = bob.decrypt(None, Some(&encrypted), None, "wrong-password").unwrap_err();
        assert!(wrong_password.starts_with("Could not unlock this message. Check the passphrase"), "{wrong_password}");
        let missing_key = restore.decrypt(None, Some(&encrypted), None, "").unwrap_err();
        assert!(missing_key.starts_with("No matching private key"), "{missing_key}");
        assert!(bob.decrypt(None, Some(&encrypted), None, "").unwrap().is_none());
        let decrypted = bob.decrypt(None, Some(&encrypted), None, "bob-test-password").unwrap().unwrap().stdout;
        assert_eq!(decrypted, plaintext);

        let certificate = alice.run(&["cert", "export", "--cert", &alice_key.fingerprint], None, None).unwrap();
        bob.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        let alice_id = &alice_key.identities[0].name;
        bob.run(&["pki", "link", "add", "--cert", &alice_key.fingerprint, "--userid", alice_id], None, None).unwrap();
        let encrypted_reply = bob.encrypt(&[(alice_key.fingerprint.clone(), alice_id.clone())],
            None, Some(plaintext), None, None).unwrap().stdout;
        assert_eq!(alice.decrypt(None, Some(&encrypted_reply), None, "").unwrap().unwrap().stdout, plaintext);

        let original = temp.path().join("original.bin");
        let ciphertext = temp.path().join("encrypted.pgp");
        let recovered = temp.path().join("recovered.bin");
        let file_contents = [0, 1, 255, 128, 42];
        fs::write(&original, file_contents).unwrap();
        save(&ciphertext, false, |output| {
            alice.encrypt(&recipient, Some(&original), None, Some(output), None)?;
            Ok(())
        }).unwrap();
        save(&recovered, false, |output| {
            bob.decrypt(Some(&ciphertext), None, Some(output), "bob-test-password")?;
            Ok(())
        }).unwrap();
        assert_eq!(fs::read(&original).unwrap(), fs::read(&recovered).unwrap());
        let mut tampered = fs::read(&ciphertext).unwrap();
        let position = tampered.len()-15;
        tampered[position] ^= 1;
        let damaged = temp.path().join("tampered.pgp");
        fs::write(&damaged, &tampered).unwrap();
        let error = save(&recovered, true, |output| {
            bob.decrypt(Some(&damaged), None, Some(output), "bob-test-password")?;
            Ok(())
        }).unwrap_err();
        assert!(error.starts_with("The encrypted data failed its integrity check")
            || error.starts_with("Could not unlock this message"), "{error}");
        assert_eq!(fs::read(&recovered).unwrap(), fs::read(&original).unwrap());
        assert_eq!(fs::read(&damaged).unwrap(), tampered);

        let signature = temp.path().join("test.sig");
        bob.run(&["sign", "--signer", &bob_key.fingerprint, "--signature-file", path_text(&signature).unwrap(),
            "--", path_text(&original).unwrap()], None, Some("bob-test-password")).unwrap();
        let verify = |sq: &Sq, signer: &str| sq.verify_detached(path_text(&original).unwrap(),
            path_text(&signature).unwrap(), signer);
        verify(&alice, &bob_key.fingerprint).unwrap();
        let missing_signer = verify(&restore, &bob_key.fingerprint).unwrap_err();
        assert!(missing_signer.contains("missing") || missing_signer.contains("not found"), "{missing_signer}");
        fs::write(&original, [99]).unwrap();
        let changed = verify(&alice, &bob_key.fingerprint).unwrap_err();
        assert!(changed.starts_with("The signature does not match the file"), "{changed}");
        fs::write(&signature, b"not a signature").unwrap();
        let invalid = verify(&alice, &bob_key.fingerprint).unwrap_err();
        assert!(invalid.starts_with("Choose a valid OpenPGP detached signature"), "{invalid}");

        let backup = temp.path().join("backup.asc");
        save_if_ready(&backup, false, |output| {
            bob.backup(&bob_key.fingerprint, "bob-test-password", "backup-password", output)
        }).unwrap().unwrap();
        let preview = restore.preview_import_file(&backup, ImportKind::SecretKey).unwrap();
        assert!(preview.includes_secrets && preview.summary.contains(&bob_key.fingerprint));
        assert!(restore.private_keys().unwrap().is_empty());
        restore.import_preview(&preview).unwrap();
        let restored_key = restore.private_keys().unwrap().remove(0);
        assert_eq!(restored_key.fingerprint, bob_key.fingerprint);
        let restored_file = temp.path().join("restored.bin");
        let unlock = |passphrase| save_if_ready(&restored_file, false, |output| {
            restore.decrypt(Some(&ciphertext), None, Some(output), passphrase)
        });
        assert!(unlock("").unwrap().is_none());
        assert!(unlock("bob-test-password").is_err());
        assert!(!restored_file.exists());
        unlock("backup-password").unwrap().unwrap();
        assert_eq!(fs::read(&restored_file).unwrap(), file_contents);

        alice.run(&["key", "expire", "--cert", &alice_key.fingerprint, "--expiration", "7d"], None, None).unwrap();
        let revised = alice.list().unwrap().into_iter().find(|key| key.fingerprint==alice_key.fingerprint).unwrap();
        assert_ne!(revised.status, alice_key.status);
        let recovery = temp.path().join("recovery.pgp");
        save(&recovery, false, |output| bob.copy_recovery_revocation(&bob_key.fingerprint, output)).unwrap();
        let preview = alice.preview_import_file(&recovery, ImportKind::Revocation).unwrap();
        assert!(preview.includes_revocations && preview.summary.contains(&bob_key.fingerprint));
        assert!(!alice.list().unwrap().into_iter().find(|key| key.fingerprint==bob_key.fingerprint).unwrap().is_revoked());
        alice.import_preview(&preview).unwrap();
        let disabled = alice.list().unwrap().into_iter().find(|key| key.fingerprint==bob_key.fingerprint).unwrap();
        assert_eq!(disabled.encryption_block(), Some("Revoked"));
        let rejected = alice.encrypt(&recipient, None, Some(plaintext), None, None).unwrap_err();
        assert!(rejected.contains("This certificate is revoked"), "{rejected}");

        let expired = Sq{home: Some(temp.path().join("expired")), ..Sq::new()};
        let expired_identity = "Expired Fixture <expired@example.org>";
        expired.run(&["--time", "20200101", "key", "generate", "--own-key", "--userid",
            expired_identity, "--expiration", "1d", "--without-password"], None, None).unwrap();
        let expired_key = expired.list().unwrap().into_iter().find(|key| key.personal).unwrap();
        let certificate = expired.run(&["cert", "export", "--cert", &expired_key.fingerprint], None, None).unwrap();
        alice.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        let expired_key = alice.list().unwrap().into_iter().find(|key| key.fingerprint==expired_key.fingerprint).unwrap();
        assert_eq!(expired_key.encryption_block(), Some("Expired"));
        let rejected = alice.encrypt(&[(expired_key.fingerprint, expired_identity.into())], None, Some(plaintext), None, None).unwrap_err();
        assert!(rejected.contains("This certificate is expired"), "{rejected}");
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn signed_encryption_reports_signer_authentication(){
        let temporary = tempfile::tempdir().unwrap();
        let sender = Sq{home: Some(temporary.path().join("sender")), ..Sq::new()};
        let receiver = Sq{home: Some(temporary.path().join("receiver")), ..Sq::new()};
        let signing_password = "sender-test-password";
        let decrypt_password = "receiver-test-password";
        sender.generate("Sender Fixture", "", "cv25519", "rfc4880", "2y", signing_password).unwrap();
        receiver.generate("Receiver Fixture", "", "cv25519", "rfc4880", "2y", decrypt_password).unwrap();
        let signer = sender.private_keys().unwrap().remove(0).fingerprint;
        let receiver_key = receiver.private_keys().unwrap().remove(0).fingerprint;
        let certificate = receiver.run(&["cert", "export", "--cert", &receiver_key], None, None).unwrap();
        sender.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        sender.run(&["pki", "link", "add", "--cert", &receiver_key, "--userid", "Receiver Fixture"], None, None).unwrap();

        let recipients = [(receiver_key, "Receiver Fixture".into())];
        let plaintext = b"A signed and encrypted message.";
        let locked = sender.encrypt(&recipients, None, Some(plaintext), None, Some((&signer, "")));
        assert!(sender.unlock_attempt(locked, "", Some(&signer)).unwrap().is_none());
        let encrypted = sender.encrypt(&recipients, None, Some(plaintext), None,
            Some((&signer, signing_password))).unwrap().stdout;
        assert!(receiver.decrypt(None, Some(&encrypted), None, "").unwrap().is_none());

        let decrypt = || receiver.decrypt(None, Some(&encrypted), None, decrypt_password).unwrap().unwrap();
        let report = decrypt();
        assert_eq!(report.stdout, plaintext);
        assert!(String::from_utf8_lossy(&report.stderr).contains("uncheckable signature"));
        let certificate = sender.run(&["cert", "export", "--cert", &signer], None, None).unwrap();
        receiver.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        assert!(String::from_utf8_lossy(&decrypt().stderr).contains("unauthenticated signature"));
        receiver.run(&["pki", "link", "add", "--cert", &signer, "--userid", "Sender Fixture"], None, None).unwrap();
        let report = String::from_utf8(decrypt().stderr).unwrap();
        assert!(report.contains("Authenticated signature made by") && report.contains(&signer), "{report}");

        let original = temporary.path().join("original.bin");
        let ciphertext = temporary.path().join("signed.pgp");
        let destination = temporary.path().join("destination.bin");
        fs::write(&original, [0, 255, 42]).unwrap();
        fs::write(&destination, b"prior file contents").unwrap();
        sender.encrypt(&recipients, Some(&original), None, Some(&ciphertext),
            Some((&signer, signing_password))).unwrap();
        let unlock = |password| save_if_ready(&destination, true, |staged| {
            receiver.decrypt(Some(&ciphertext), None, Some(staged), password)
        });
        assert!(unlock("").unwrap().is_none());
        assert_eq!(fs::read(&destination).unwrap(), b"prior file contents");
        let report = unlock(decrypt_password).unwrap().unwrap();
        assert!(String::from_utf8_lossy(&report.stderr).contains("Authenticated signature made by"));
        assert_eq!(fs::read(&destination).unwrap(), [0, 255, 42]);
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn locked_software_keys_prompt_only_when_the_operation_needs_them(){
        let temporary = tempfile::tempdir().unwrap();
        let owner = Sq{home: Some(temporary.path().join("owner")), ..Sq::new()};
        let public_only = Sq{home: Some(temporary.path().join("public")), ..Sq::new()};
        let password = "fixture-current-passphrase";
        let secret = password_file(password).unwrap();
        owner.run(&["--time", "2024-01-01", "key", "generate", "--own-key", "--name", "Protected Fixture",
            "--expiration", "never", "--new-password-file", path_text(secret.path()).unwrap()], None, None).unwrap();
        let fingerprint = owner.private_keys().unwrap().remove(0).fingerprint;
        let certificate = owner.run(&["cert", "export", "--cert", &fingerprint], None, None).unwrap();
        public_only.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        let input = temporary.path().join("message");
        fs::write(&input, b"Locked key test.").unwrap();
        let sign = ["sign", "--signer", &fingerprint, "--signature-file", "-", "--", path_text(&input).unwrap()];
        let attempt = |sq: &Sq, args: &[&str], passphrase| {
            sq.unlock_attempt(sq.run(args, None, Some(passphrase)), passphrase, Some(&fingerprint))
        };
        assert!(attempt(&public_only, &sign, "").is_err());
        assert!(attempt(&owner, &sign, "").unwrap().is_none());
        let wrong = attempt(&owner, &sign, "wrong-password").unwrap_err();
        assert!(wrong.starts_with("Could not unlock the key"), "{wrong}");
        assert!(!attempt(&owner, &sign, password).unwrap().unwrap().stdout.is_empty());

        let expire = ["key", "expire", "--cert", &fingerprint, "--expiration", "40d"];
        let original_expiry = owner.list().unwrap().remove(0).expires_on;
        assert!(attempt(&owner, &expire, "").unwrap().is_none());
        assert_eq!(owner.list().unwrap().remove(0).expires_on, original_expiry);
        assert!(attempt(&owner, &expire, password).unwrap().is_some());
        assert_ne!(owner.list().unwrap().remove(0).expires_on, original_expiry);

        let backup = temporary.path().join("backup.asc");
        let copy = |passphrase| save_if_ready(&backup, false, |output| {
            owner.backup(&fingerprint, passphrase, "new-backup-passphrase", output)
        });
        assert!(copy("").unwrap().is_none());
        assert!(!backup.exists());
        assert!(copy(password).unwrap().is_some());
        assert!(backup.is_file());

        let revoke = ["key", "revoke", "--cert", &fingerprint, "--reason", "superseded", "--message", "", "--output", "-"];
        assert!(attempt(&owner, &revoke, "").unwrap().is_none());
        assert!(!owner.list().unwrap().remove(0).is_revoked());
        let revocation = attempt(&owner, &revoke, password).unwrap().unwrap().stdout;
        owner.run(&["cert", "import", "-"], Some(&revocation), None).unwrap();
        assert!(owner.list().unwrap().remove(0).is_revoked());
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn nist_curves_can_sign_and_encrypt(){
        let temporary = tempfile::tempdir().unwrap();
        let plaintext = b"NIST curve OpenPGP round trip\x00\xff";
        let password = "curve fixture passphrase";
        for (key_type, identity) in [("nistp256", "NIST P-256"), ("nistp521", "NIST P-521")]{
            let app = Sq{home: Some(temporary.path().join(key_type)), ..Sq::new()};
            app.generate(identity, "", key_type, "rfc4880", "2y", password).unwrap();
            let key = app.private_keys().unwrap().remove(0);
            let details = app.inspect_certificate(&key.fingerprint).unwrap();
            assert!(details.contains("Public-key algo: ECDSA") && details.contains("Public-key algo: ECDH"), "{details}");
            let curves: Vec<_> = details.lines().filter_map(|line| line.trim().strip_prefix("Curve: ")).collect();
            assert_eq!(curves, [identity; 4]);
            let recipients = [(key.fingerprint.clone(), identity.to_owned())];
            let ciphertext = app.encrypt(&recipients, None, Some(plaintext), None,
                Some((&key.fingerprint, password))).unwrap().stdout;
            let decrypted = app.decrypt(None, Some(&ciphertext), None, password).unwrap().unwrap();
            assert_eq!(decrypted.stdout, plaintext);
            assert!(String::from_utf8_lossy(&decrypted.stderr).contains("Authenticated signature made by"));
        }
    }

    #[test]
    #[ignore = "requires sq 1.5+ with RFC 9980 support and access to local sockets"]
    fn post_quantum_profile(){
        check_post_quantum_profile("mldsa87-ed448", "ML-DSA-87+Ed448", "ML-KEM-1024+X448");
    }

    #[test]
    #[ignore = "requires sq 1.5+ with RFC 9980 support and access to local sockets"]
    fn compact_post_quantum_profile(){
        check_post_quantum_profile("mldsa65-ed25519", "ML-DSA-65+Ed25519", "ML-KEM-768+X25519");
    }

    fn check_post_quantum_profile(suite: &str, signing_algorithm: &str, encryption_algorithm: &str){
        let temp = tempfile::tempdir().unwrap();
        let owner = Sq{home: Some(temp.path().join("owner")), ..Sq::new()};
        let contact = Sq{home: Some(temp.path().join("contact")), ..Sq::new()};
        let restored = Sq{home: Some(temp.path().join("restored")), ..Sq::new()};
        owner.generate("Hybrid User", "hybrid@example.org", suite, "rfc9580", "1y",
            "hybrid-test-password").unwrap();
        let key = owner.list().unwrap().into_iter().find(|key| key.personal).unwrap();
        assert_eq!(key.fingerprint.len(), 64);

        let certificate = owner.run(&["cert", "export", "--cert", &key.fingerprint], None, None).unwrap();
        contact.run(&["cert", "import", "-"], Some(&certificate.stdout), None).unwrap();
        let details = contact.run(&["inspect", "--cert", &key.fingerprint], None, None).unwrap();
        let details = String::from_utf8_lossy(&details.stdout);
        assert!(details.contains(signing_algorithm) && details.contains(encryption_algorithm), "{details}");
        let identity = &key.identities[0].name;
        contact.run(&["pki", "link", "add", "--cert", &key.fingerprint, "--userid", identity], None, None).unwrap();

        let plaintext = b"Post-quantum round trip\x00\xff";
        let recipients = [(key.fingerprint.clone(), identity.clone())];
        let encrypted = contact.encrypt(&recipients, None, Some(plaintext), None, None).unwrap().stdout;
        let result = owner.decrypt(None, Some(&encrypted), None, "hybrid-test-password").unwrap().unwrap();
        assert_eq!(result.stdout, plaintext);

        let file = temp.path().join("message.bin");
        let signature = temp.path().join("message.sig");
        fs::write(&file, plaintext).unwrap();
        let (file, signature) = (path_text(&file).unwrap(), path_text(&signature).unwrap());
        owner.run(&["sign", "--signer", &key.fingerprint, "--signature-file", signature, "--", file],
            None, Some("hybrid-test-password")).unwrap();
        contact.verify_detached(file, signature, &key.fingerprint).unwrap();

        let backup = temp.path().join("hybrid-backup.asc");
        save_if_ready(&backup, false, |output| {
            owner.backup(&key.fingerprint, "hybrid-test-password", "hybrid-backup-password", output)
        }).unwrap().unwrap();
        restored.run(&["key", "import", "--", path_text(&backup).unwrap()], None, None).unwrap();
        let result = restored.decrypt(None, Some(&encrypted), None, "hybrid-backup-password").unwrap().unwrap();
        assert_eq!(result.stdout, plaintext);
    }
}
