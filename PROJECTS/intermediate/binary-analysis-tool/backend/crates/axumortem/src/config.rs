// ©AngelaMos | 2026
// config.rs
//
// Application configuration via CLI arguments and
// environment variables
//
// AppConfig derives clap::Parser to accept database_url,
// host (default 0.0.0.0), port (default 3000),
// max_upload_size (default 50 MiB), cors_origin (default
// wildcard), max_concurrent_analyses (default 2),
// analysis_memory_limit (default 384 MiB for each analysis),
// and analysis_timeout (default 60 seconds). Each of these
// maps to both a --long flag and an environment variable.
// healthcheck is only a flag. bind_address formats the
// host:port string for the TCP listener and for the health
// check that connects to it.
//
// Connects to:
//   main.rs            - parsed at startup
//   state.rs           - stored as Arc<AppConfig>
//   routes/mod.rs      - max_upload_size
//   routes/upload.rs   - analysis limits
//   middleware/cors.rs - cors_origin read by layer()

use std::num::NonZeroUsize;

use clap::Parser;

const DEFAULT_HOST: &str = "0.0.0.0";
const DEFAULT_PORT: u16 = 3000;
const DEFAULT_MAX_UPLOAD_BYTES: usize = 52_428_800;
const DEFAULT_CORS_ORIGIN: &str = "*";
const DEFAULT_CONCURRENT_ANALYSES: NonZeroUsize = NonZeroUsize::new(2).unwrap();
const DEFAULT_ANALYSIS_MEMORY_BYTES: u64 = 402_653_184;
const DEFAULT_ANALYSIS_SECONDS: u64 = 60;

#[derive(Parser, Debug)]
pub struct AppConfig {
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: String,

    #[arg(long, env = "HOST", default_value = DEFAULT_HOST)]
    pub host: String,

    #[arg(long, env = "PORT", default_value_t = DEFAULT_PORT)]
    pub port: u16,

    #[arg(long, env = "MAX_UPLOAD_SIZE", default_value_t = DEFAULT_MAX_UPLOAD_BYTES)]
    pub max_upload_size: usize,

    #[arg(long, env = "CORS_ORIGIN", default_value = DEFAULT_CORS_ORIGIN)]
    pub cors_origin: String,

    #[arg(long, env = "MAX_CONCURRENT_ANALYSES", default_value_t = DEFAULT_CONCURRENT_ANALYSES)]
    pub max_concurrent_analyses: NonZeroUsize,

    #[arg(long, env = "ANALYSIS_MEMORY_LIMIT", default_value_t = DEFAULT_ANALYSIS_MEMORY_BYTES)]
    pub analysis_memory_limit: u64,

    #[arg(long, env = "ANALYSIS_TIMEOUT", default_value_t = DEFAULT_ANALYSIS_SECONDS)]
    pub analysis_timeout: u64,

    #[arg(long, help = "Ask a running server whether it is healthy, and exit")]
    pub healthcheck: bool,
}

impl AppConfig {
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}
