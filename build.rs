use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=resources/app.rc");
    println!("cargo:rerun-if-changed=resources/app.manifest");
    println!("cargo:rerun-if-changed=resources/wintun/wintun.dll");

    embed_resource::compile("resources/app.rc", embed_resource::NONE)
        .manifest_required()
        .expect("UAC manifesti kaynağa gömülemedi");

    copy_wintun_next_to_binary();
}

/// Geliştirme sırasında `cargo run` ve testlerin resmî imzalı DLL'i ikili dosyanın
/// yanında bulabilmesi için kopyalar. Çalışma zamanında hiçbir indirme yapılmaz.
fn copy_wintun_next_to_binary() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR yok"));
    let source = manifest_dir
        .join("resources")
        .join("wintun")
        .join("wintun.dll");
    let Some(out_dir) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        return;
    };
    // Cargo'nun iç düzeni `.../<profil>/build/<paket>/<hash>/out` biçimindedir;
    // hedef profil klasörü en yakın `build` klasörünün üst dizinidir.
    let Some(profile_dir) = out_dir
        .ancestors()
        .find(|dir| dir.file_name().and_then(|name| name.to_str()) == Some("build"))
        .and_then(Path::parent)
    else {
        println!("cargo:warning=hedef profil klasörü belirlenemedi; wintun.dll kopyalanmadı");
        return;
    };
    if !source.is_file() {
        panic!("resources/wintun/wintun.dll bulunamadı; resmî imzalı DLL depoda olmalıdır");
    }
    let destination = profile_dir.join("wintun.dll");
    if let Err(error) = copy_if_different(&source, &destination) {
        println!("cargo:warning=wintun.dll ikili dosyanın yanına kopyalanamadı: {error}");
    }
}

fn copy_if_different(source: &Path, destination: &Path) -> std::io::Result<()> {
    if let (Ok(src), Ok(dst)) = (fs::metadata(source), fs::metadata(destination))
        && src.len() == dst.len()
        && let (Ok(src_bytes), Ok(dst_bytes)) = (fs::read(source), fs::read(destination))
        && src_bytes == dst_bytes
    {
        return Ok(());
    }
    fs::copy(source, destination)?;
    Ok(())
}
