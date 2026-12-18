// Generates the gRPC code from proto/ at build time. protoc comes from the
// protoc-bin-vendored crate, so no system install is needed.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // SAFETY: single-threaded build script.
    unsafe { std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?) };
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR")?);
    tonic_prost_build::configure()
        .file_descriptor_set_path(out.join("filegateway_descriptor.bin"))
        .compile_protos(&["proto/filegateway/v1/file_gateway.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}
