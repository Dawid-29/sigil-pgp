use super::*;

fn gpg(home: &Path, passphrase: &Path, args: &[&str])-> Output{
    let output = Command::new("gpg").args(["--no-options", "--homedir"])
        .arg(home).args(["--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-file"])
        .arg(passphrase).args(args).stdin(Stdio::null()).output().expect("Could not start GnuPG");
    assert!(output.status.success(), "gpg {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

#[test]
#[ignore = "requires GnuPG, sq 1.5+, and access to local key-agent sockets"]
fn gnupg_interoperability(){
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let gnupg_home = tempfile::tempdir_in(root).unwrap();
    let gpg_password = root.join("gpg-passphrase");
    fs::write(&gpg_password, b"test-gnupg-passphrase").unwrap();
    let run_gpg = |args: &[&str]| gpg(gnupg_home.path(), &gpg_password, args);
    let gpg_identity = "GnuPG User <interop-gpg@example.org>";
    run_gpg(&["--quick-generate-key", gpg_identity, "rsa3072", "cert,sign", "1y"]);
    let listing = run_gpg(&["--with-colons", "--list-secret-keys", "interop-gpg@example.org"]);
    let listing = String::from_utf8(listing.stdout).unwrap();
    let gpg_fingerprint = listing.lines().find(|line| line.starts_with("fpr:"))
        .and_then(|line| line.split(':').nth(9)).unwrap();
    run_gpg(&["--quick-add-key", gpg_fingerprint, "rsa3072", "encr", "1y"]);
    let gpg_public = run_gpg(&["--armor", "--export", gpg_fingerprint]).stdout;
    let gpg_secret = run_gpg(&["--armor", "--export-secret-keys", gpg_fingerprint]).stdout;

    let app = Sq{home: Some(root.join("app")), ..Sq::new()};
    let migration = Sq{home: Some(root.join("migration")), ..Sq::new()};
    let restored = Sq{home: Some(root.join("restored")), ..Sq::new()};
    app.generate("Sequoia User", "interop-sq@example.org", "cv25519", "rfc4880", "1y",
        "test-sequoia-passphrase").unwrap();
    let app_key = app.list().unwrap().into_iter().find(|key| key.personal).unwrap();
    let app_fingerprint = &app_key.fingerprint;
    let app_public = root.join("app-public.asc");
    app.run(&["cert", "export", "--cert", app_fingerprint, "--output", path_text(&app_public).unwrap()],
        None, None).unwrap();
    run_gpg(&["--import", path_text(&app_public).unwrap()]);
    app.run(&["cert", "import", "-"], Some(&gpg_public), None).unwrap();
    let recipient = [(gpg_fingerprint.to_owned(), gpg_identity.to_owned())];

    let bytes = b"interop\x00\xff\n";
    let original = root.join("binary input.txt");
    fs::write(&original, bytes).unwrap();
    let input = path_text(&original).unwrap();
    assert!(app.encrypt(&recipient, Some(&original), None, None, None).is_err());
    app.run(&["pki", "link", "add", "--cert", gpg_fingerprint, "--userid", gpg_identity], None, None).unwrap();

    let gpg_encrypted = root.join("gpg-to-app.pgp");
    run_gpg(&["--trust-model", "always", "--recipient", app_fingerprint, "--output",
        path_text(&gpg_encrypted).unwrap(), "--encrypt", input]);
    assert_eq!(app.decrypt(Some(&gpg_encrypted), None, None, "test-sequoia-passphrase").unwrap().unwrap().stdout, bytes);
    let mut tampered = fs::read(&gpg_encrypted).unwrap();
    let position = tampered.len()-15;
    tampered[position] ^= 1;
    let error = app.decrypt(None, Some(&tampered), None, "test-sequoia-passphrase").unwrap_err();
    assert!(error.starts_with("The encrypted data failed its integrity check"), "{error}");

    let app_encrypted = root.join("app-to-gpg.pgp");
    app.encrypt(&recipient, Some(&original), None, Some(&app_encrypted), None).unwrap();
    assert_eq!(run_gpg(&["--decrypt", path_text(&app_encrypted).unwrap()]).stdout, bytes);

    let gpg_signature = root.join("gpg.sig");
    let gpg_signature = path_text(&gpg_signature).unwrap();
    run_gpg(&["--local-user", gpg_fingerprint, "--output", gpg_signature, "--detach-sign", input]);
    app.verify_detached(input, gpg_signature, gpg_fingerprint).unwrap();
    let missing = app.verify_detached(input, gpg_signature, app_fingerprint).unwrap_err();
    assert!(missing.contains("no eligible") || missing.contains("uncheckable") || missing.contains("could not authenticate"), "{missing}");

    let app_signature = root.join("app.sig");
    let app_signature = path_text(&app_signature).unwrap();
    app.run(&["sign", "--signer", app_fingerprint, "--signature-file", app_signature, "--", input],
        None, Some("test-sequoia-passphrase")).unwrap();
    run_gpg(&["--verify", app_signature, input]);

    migration.run(&["key", "import", "-"], Some(&gpg_secret), None).unwrap();
    let migrated = migration.list().unwrap().into_iter().find(|key| key.fingerprint==gpg_fingerprint).unwrap();
    assert!(migrated.personal);
    assert_eq!(migration.decrypt(Some(&app_encrypted), None, None, "test-gnupg-passphrase").unwrap().unwrap().stdout, bytes);

    let backup = root.join("migration-backup.asc");
    save_if_ready(&backup, false, |output| {
        migration.backup(gpg_fingerprint, "test-gnupg-passphrase", "new-backup-passphrase", output)
    }).unwrap().unwrap();
    restored.run(&["key", "import", "--", path_text(&backup).unwrap()], None, None).unwrap();
    assert!(restored.decrypt(Some(&app_encrypted), None, None, "test-gnupg-passphrase").is_err());
    assert_eq!(restored.decrypt(Some(&app_encrypted), None, None, "new-backup-passphrase").unwrap().unwrap().stdout, bytes);

    let _ = Command::new("gpgconf").arg("--homedir").arg(gnupg_home.path()).args(["--kill", "gpg-agent"]).status();
}
