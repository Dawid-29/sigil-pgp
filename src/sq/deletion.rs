use super::*;

#[test]
#[ignore = "requires sq 1.5+ and access to local keystore sockets"]
fn deletion_requires_revocation_only_for_personal_keys(){
    let temporary = tempfile::tempdir().unwrap();
    let app = Sq{home: Some(temporary.path().join("app")), ..Sq::new()};
    let peer = Sq{home: Some(temporary.path().join("peer")), ..Sq::new()};
    let email = "shared-identity@example.org";
    app.generate("Personal Fixture", email, "cv25519", "rfc4880", "1y", "deletion-test-password").unwrap();
    peer.generate("Contact Fixture", email, "mldsa87-ed448", "rfc9580", "1y", "peer-test-password").unwrap();

    let personal = app.private_keys().unwrap().remove(0).fingerprint;
    let contact = peer.private_keys().unwrap().remove(0).fingerprint;
    assert_eq!(contact.len(), 64);
    let certificate = peer.run(&["cert", "export", "--cert", &contact], None, None).unwrap().stdout;
    app.run(&["cert", "import", "-"], Some(&certificate), None).unwrap();
    app.run(&["pki", "link", "add", "--cert", &contact, "--userid",
        "Contact Fixture <shared-identity@example.org>"], None, None).unwrap();

    let cert_store = app.configured_path("certificate store").unwrap();
    let lock_path = cert_store.join("writelock");
    let error = app.delete_key(&personal, true).unwrap_err();
    assert!(error.contains("Revoke this personal key"), "{error}");
    assert!(app.delete_key(&personal, false).is_err());
    assert_eq!(app.private_keys().unwrap().len(), 1);

    let lock = fs::OpenOptions::new().write(true).open(lock_path).unwrap();
    lock.lock().unwrap();
    let error = app.delete_key(&contact, false).unwrap_err();
    assert!(error.contains("Could not lock the Sequoia certificate store"), "{error}");
    assert!(app.run(&["cert", "export", "--cert", &contact], None, None).is_ok());
    drop(lock);
    app.delete_key(&contact, false).unwrap();
    assert!(app.run(&["cert", "export", "--cert", &contact], None, None).is_err());
    assert_eq!(app.list().unwrap().len(), 1);
    assert!(app.run(&["key", "export", "--cert", &personal], None, None).is_ok());
    assert!(peer.run(&["cert", "export", "--cert", &contact], None, None).is_ok());

    let revocation = app.run(&["key", "revoke", "--cert", &personal, "--reason", "compromised",
        "--message", "Temporary key deletion test", "--output", "-"], None, Some("deletion-test-password")).unwrap().stdout;
    app.run(&["cert", "import", "-"], Some(&revocation), None).unwrap();
    app.delete_key(&personal, true).unwrap();
    assert!(app.private_keys().unwrap().is_empty());
    assert!(app.list().unwrap().is_empty());
    assert!(app.run(&["key", "export", "--cert", &personal], None, None).is_err());
    assert!(app.run(&["cert", "export", "--cert", &personal], None, None).is_err());

    app.run(&["cert", "import", "-"], Some(&certificate), None).unwrap();
    assert!(app.list().unwrap().iter().any(|key| key.fingerprint==contact));
}
