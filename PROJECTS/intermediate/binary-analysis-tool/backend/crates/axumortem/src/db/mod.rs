// ©AngelaMos | 2026
// mod.rs
//
// Database module exports and migration runner
//
// Declares the models and queries submodules. pool_options
// has the settings of the connection pool. A connection must
// be there within PATIENCE, which covers the wait for a free
// one, connecting, and the ping that sqlx sends over one that
// was used before. So a database that is gone or that hangs
// is noticed at the first question of a request. A
// connection would keep its buffers at the size of the
// largest result it has carried, so after_release shrinks
// them.
// run_migrations executes embedded SQLx migrations from
// the ./migrations directory against the provided PgPool.
//
// Connects to:
//   main.rs      - called at startup
//   db/models.rs - row and input structs
//   db/queries.rs - SQL query functions

pub mod models;
pub mod queries;

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgPool};

const MAX_CONNECTIONS: u32 = 20;
const PATIENCE: Duration = Duration::from_secs(5);

pub fn pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .acquire_timeout(PATIENCE)
        .after_release(|connection, _| {
            Box::pin(async {
                connection.shrink_buffers();
                Ok(true)
            })
        })
}

pub async fn run_migrations(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA_WITH_NUMBERS: [&str; 3] = [
        include_str!("../../migrations/001_initial.sql"),
        include_str!("../../migrations/002_failed_passes.sql"),
        include_str!("../../migrations/003_engine_version.sql"),
    ];
    const NUMBERS_TO_TEXT: &str = include_str!("../../migrations/004_entry_point_text.sql");
    const ROWS: &str = "INSERT INTO analyses \
        (sha256, slug, file_name, file_size, format, architecture, engine_version, entry_point) \
        VALUES ('a', 'a', '', 1, 'ELF', 'x86_64', 0, 4176), \
               ('b', 'b', '', 1, 'ELF', 'x86_64', 0, -2130701668), \
               ('c', 'c', '', 1, 'ELF', 'x86_64', 0, NULL)";

    #[sqlx::test(migrations = false)]
    #[ignore = "needs a PostgreSQL server in DATABASE_URL"]
    async fn stored_entry_points_become_the_addresses_they_stand_for(db: PgPool) {
        for statements in SCHEMA_WITH_NUMBERS
            .into_iter()
            .chain([ROWS, NUMBERS_TO_TEXT])
        {
            sqlx::raw_sql(statements).execute(&db).await.unwrap();
        }
        let entry_points: Vec<Option<String>> =
            sqlx::query_scalar("SELECT entry_point FROM analyses ORDER BY sha256")
                .fetch_all(&db)
                .await
                .unwrap();

        assert_eq!(
            entry_points,
            [
                Some("0x1050".into()),
                Some("0xffffffff8100129c".into()),
                None
            ]
        );
    }
}
