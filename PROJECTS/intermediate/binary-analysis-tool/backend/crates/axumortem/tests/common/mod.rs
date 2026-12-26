// ©AngelaMos | 2026
// mod.rs
//
// Helper shared by the server integration tests
//
// fixture reads a binary from the fixtures of the engine
// crate.

pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../axumortem-engine/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR"),
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
}
