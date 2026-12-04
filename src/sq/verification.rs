use super::{Result, Sq, command_error, is_fingerprint};
use std::ffi::OsStr;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SignatureCounts{
    pub authenticated: usize,
    pub unauthenticated: usize,
    pub uncheckable: usize,
    pub bad: usize,
}

pub struct FileVerification{
    pub fully_verified: bool,
    pub summary: String,
    pub details: String,
}

impl Sq{
    pub fn verify_file(&self, file: &str, signature: &str)-> Result<FileVerification>{
        let output = self.command_output(&["--verbose", "verify", "--signatures", "1",
            "--signature-file", signature, "--", file], None, None)?;
        let succeeded = output.status.success();
        let details = if succeeded{
            String::from_utf8_lossy(&output.stderr).trim().to_owned()
        }else{
            command_error(&output)
        };
        let counts = details.lines().rev().find_map(signature_counts);
        let failed_with = |message: &str| !succeeded && details.lines().any(|line| {
            line.trim_start().strip_prefix("Error: ").is_some_and(|reason| reason.starts_with(message))
        });
        // sq also returns an error when it checked signatures but found no
        // authenticated signer. Use the counts to distinguish that from bad signatures.
        let only_lacks_authentication = !succeeded && details.lines().next_back().is_some_and(|line| {
            line.trim()=="Error: Verification failed: could not authenticate any signatures"
        });
        let missing_certificate = details.lines().any(|line| {
            line.trim_start().starts_with("Can't authenticate signature allegedly made by ")
                && line.ends_with(": missing certificate.")
        });
        let mut fully_verified = false;
        let heading = match counts.as_ref(){
            _ if failed_with("Message has been manipulated") => "The signature does not match the file.",
            _ if failed_with("Expected a detached signature") => "Choose a valid OpenPGP detached signature file.",
            Some(counts) if counts.bad==0 && (succeeded || (only_lacks_authentication && counts.authenticated==0)) => {
                match (counts.authenticated, counts.unauthenticated, counts.uncheckable){
                    (verified, 0, 0) if verified>0 => {
                        fully_verified = true;
                        if verified==1{"Valid signature. Signer identity verified."}
                        else{"All signatures are valid. Signer identities verified."}
                    }
                    (0, 1, 0) => "Valid signature. Signer identity unverified.",
                    (0, _, 0) if counts.unauthenticated>1 => "Valid signatures. Signer identities unverified.",
                    (0, 0, _) if missing_certificate => {
                        "A signer’s public certificate is missing. Import it into Contacts to check the signature."
                    }
                    (0, 0, _) => "Sequoia could not check any signature.",
                    _ => "Some signatures have an unverified signer identity or could not be checked.",
                }
            }
            _ => "File signature verification failed.",
        };
        let mut summary = heading.to_owned();
        for line in details.lines(){
            if let Some(signer) = signer_description(line){
                summary.push_str("\n\n");
                summary.push_str(&signer);
            }
        }
        Ok(FileVerification{fully_verified, summary, details})
    }
}

pub fn signature_counts(line: &str)-> Option<SignatureCounts>{
    // sq prints a final, comma-separated report with a count for each signature status.
    let mut fields = line.trim().strip_suffix('.')?.split(", ");
    let (count, status) = fields.next()?.split_once(char::is_whitespace)?;
    if status.trim_end_matches('s')!="authenticated signature"{
        return None;
    }
    let mut counts = SignatureCounts{authenticated: count.parse().ok()?, ..Default::default()};
    for field in fields{
        let (count, status) = field.split_once(char::is_whitespace)?;
        let count: usize = count.parse().ok()?;
        match status.trim_end_matches('s'){
            "unauthenticated signature" => counts.unauthenticated = count,
            "uncheckable signature" => counts.uncheckable = count,
            "bad signature" | "bad key" | "broken signature" => counts.bad = counts.bad.checked_add(count)?,
            _ => return None,
        }
    }
    Some(counts)
}

fn signer_description(line: &str)-> Option<String>{
    let line = line.trim_start();
    let (signer, label) = if let Some(signer) = line.strip_prefix("Authenticated signature made by "){
        (signer, "Verified signer")
    }else if let Some(signer) = line.strip_prefix("Can't authenticate signature made by "){
        (signer.strip_suffix(": the certificate can't be authenticated.")?, "Unverified signer identity")
    }else if let Some(signer) = line.strip_prefix("Can't authenticate signature allegedly made by "){
        (signer.strip_suffix(": missing certificate.")?, "Claimed signing key")
    }else{
        (line.strip_prefix("Error verifying signature made by ")?.strip_suffix(':')?, "Signing key from the signature")
    };
    let (key, user_id) = signer.split_once(" (").map_or((signer, None), |(key, user_id)| (key, user_id.strip_suffix(')')));
    if !(is_fingerprint(OsStr::new(key)) || (key.len()==16 && key.bytes().all(|byte| byte.is_ascii_hexdigit()))){
        return None;
    }
    Some(match user_id{
        Some(user_id) => format!("{label}  {user_id}\n{key}"),
        None => format!("{label}\n{key}"),
    })
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::sq::path_text;
    use std::fs;

    #[test]
    fn signature_reports_distinguish_trust_from_verification(){
        assert_eq!(signature_counts("0\u{a0}authenticated signatures."), Some(SignatureCounts::default()));
        assert_eq!(signature_counts(concat!(
            "1\u{a0}authenticated signature, 2\u{a0}unauthenticated signatures, ",
            "3\u{a0}uncheckable signatures, 1\u{a0}bad signature.",
        )), Some(SignatureCounts{authenticated: 1, unauthenticated: 2, uncheckable: 3, bad: 1}));
        assert_eq!(signature_counts("Decrypted by a key."), None);
    }

    #[test]
    #[ignore = "requires a real sq 1.5+ installation and access to local sockets"]
    fn detached_verification_finds_signers_without_manual_selection(){
        let fixture = tempfile::tempdir().unwrap();
        let signer = Sq{home: Some(fixture.path().join("signer")), ..Sq::new()};
        let verifier = Sq{home: Some(fixture.path().join("verifier")), ..Sq::new()};
        let identity = "Signer Fixture";
        let second = "Second Fixture";
        signer.generate(identity, "", "cv25519", "rfc4880", "2y", "").unwrap();
        signer.generate(second, "", "mldsa87-ed448", "rfc9580", "2y", "").unwrap();
        let keys = signer.list().unwrap();
        let fingerprint = &keys.iter().find(|key| key.identities.iter().any(|id| id.name==identity)).unwrap().fingerprint;
        let other = &keys.iter().find(|key| key.identities.iter().any(|id| id.name==second)).unwrap().fingerprint;
        let original = fixture.path().join("original");
        let tampered = fixture.path().join("tampered");
        let signature = fixture.path().join("original.sig");
        let multiple = fixture.path().join("multiple.sig");
        fs::write(&original, b"original signed file\x00\xff").unwrap();
        fs::write(&tampered, b"changed file\x00\xff").unwrap();
        let original = path_text(&original).unwrap();
        let tampered = path_text(&tampered).unwrap();
        let signature = path_text(&signature).unwrap();
        let sign = |key| signer.run(&["sign", "--binary", "--signer", key, "--signature-file", "-", "--", original], None, None)
            .unwrap().stdout;
        let valid_bytes = sign(fingerprint);
        fs::write(signature, &valid_bytes).unwrap();
        fs::write(&multiple, [valid_bytes, sign(other)].concat()).unwrap();
        let multiple = path_text(&multiple).unwrap();

        let unknown = verifier.verify_file(original, signature).unwrap();
        assert!(!unknown.fully_verified && unknown.summary.contains("Claimed signing key"), "{}", unknown.summary);
        let import = |key| {
            let certificate = signer.run(&["cert", "export", "--cert", key], None, None).unwrap().stdout;
            verifier.run(&["cert", "import", "-"], Some(&certificate), None).unwrap();
        };
        import(fingerprint);
        let unverified = verifier.verify_file(original, signature).unwrap();
        assert!(!unverified.fully_verified && unverified.summary.contains("Valid signature. Signer identity unverified"));
        assert!(unverified.summary.contains(fingerprint) && unverified.summary.contains(identity));
        verifier.link_identity(fingerprint, identity).unwrap();
        let verified = verifier.verify_file(original, signature).unwrap();
        assert!(verified.fully_verified && verified.summary.contains(fingerprint) && verified.summary.contains(identity));
        let mixed = verifier.verify_file(original, multiple).unwrap();
        assert!(!mixed.fully_verified && mixed.summary.contains(fingerprint) && mixed.summary.contains("Claimed signing key"));
        import(other);
        let mixed = verifier.verify_file(original, multiple).unwrap();
        assert!(!mixed.fully_verified && mixed.summary.contains(fingerprint) && mixed.summary.contains(other), "{}", mixed.summary);
        verifier.link_identity(other, second).unwrap();
        let both = verifier.verify_file(original, multiple).unwrap();
        assert!(both.fully_verified && both.summary.contains(identity) && both.summary.contains(second));
        let mismatch = verifier.verify_file(tampered, signature).unwrap();
        assert!(!mismatch.fully_verified && mismatch.summary.starts_with("The signature does not match the file"),
            "{}\n{}", mismatch.summary, mismatch.details);
        let invalid = verifier.verify_file(original, original).unwrap();
        assert!(!invalid.fully_verified && invalid.summary.starts_with("Choose a valid OpenPGP detached signature"));
    }
}
