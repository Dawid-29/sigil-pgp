use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

fn main(){
    println!("cargo:rerun-if-env-changed=QMAKE");
    for file in ["src/bridge.rs", "src/desktop.cpp", "src/desktop.h", "src/desktop_style.h"]{
        println!("cargo:rerun-if-changed={file}");
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("windows"){
        println!("cargo:rerun-if-changed=src/sigil.rc");
        println!("cargo:rerun-if-changed=src/sigil.ico");
        embed_resource::compile("src/sigil.rc", embed_resource::NONE)
            .manifest_required().expect("Could not embed Sigil's Windows icon.");
    }

    let mut candidates = vec![OsString::from("qmake6"), OsString::from("qmake")];
    if let Some(qmake) = std::env::var_os("QMAKE"){
        candidates = vec![qmake];
    }
    let qmake = candidates.into_iter().find(|program| {
        query(program, "QT_VERSION").is_some_and(|version| version.starts_with("6."))
    }).expect("Qt 6 development tools are required. Install qt6-qtbase-devel or set QMAKE.");

    let headers = qt_path(&qmake, "QT_INSTALL_HEADERS");
    let libraries = qt_path(&qmake, "QT_INSTALL_LIBS");
    let modules = ["Widgets", "Gui", "Concurrent", "Core"];

    let mut cpp = cxx_build::bridge("src/bridge.rs");
    cpp.file("src/desktop.cpp").include(".").include(&headers).std("c++17");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref()==Ok("msvc"){
        cpp.flag("/utf-8").flag("/Zc:__cplusplus");
    }else{
        cpp.flag_if_supported("-fPIC");
    }
    for module in modules{
        cpp.include(headers.join(format!("Qt{module}")));
    }
    cpp.compile("pgp_tool_qt");

    println!("cargo:rustc-link-search=native={}", libraries.display());
    for module in modules{
        println!("cargo:rustc-link-lib=dylib=Qt6{module}");
    }
}

fn query(program: &OsString, property: &str)-> Option<String>{
    let output = Command::new(program).args(["-query", property]).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn qt_path(qmake: &OsString, property: &str)-> PathBuf{
    PathBuf::from(query(qmake, property).unwrap_or_else(|| panic!("qmake could not report {property}")))
}
