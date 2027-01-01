//! Limit simultaneous database containers on shared Docker runners.

use std::process::Command;
use std::time::Duration;

use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt, TestcontainersError};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::{Instant, sleep};

static SLOTS: Semaphore = Semaphore::const_new(4);

pub(super) struct PostgresFixture {
    pub(super) port: u16,
    _container: ContainerAsync<Postgres>,
    _slot: SemaphorePermit<'static>,
}

pub(super) async fn start_postgres() -> Option<PostgresFixture> {
    let slot = SLOTS.acquire().await.expect("fixture semaphore is open");
    let container = match Postgres::default().with_tag("18-alpine").start().await {
        Ok(container) => container,
        Err(error) => {
            let daemon_available = Command::new("docker")
                .arg("info")
                .output()
                .is_ok_and(|output| output.status.success());
            assert!(
                !daemon_available && std::env::var_os("CI").is_none(),
                "PostgreSQL container startup failed: {error}"
            );
            eprintln!("skipping PostgreSQL fixture without Docker: {error}");
            return None;
        }
    };

    // Docker can report database readiness before publishing its IPv4 port.
    let deadline = Instant::now() + Duration::from_secs(5);
    let port = loop {
        match container.get_host_port_ipv4(5432).await {
            Ok(port) => break port,
            Err(TestcontainersError::PortNotExposed { .. }) if Instant::now() < deadline => {
                sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("PostgreSQL host port unavailable: {error}"),
        }
    };
    // Docker's port proxy accepts a connection before the server behind it does.
    let url = format!("postgresql://postgres:postgres@127.0.0.1:{port}/postgres");
    while let Err(error) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await {
        assert!(
            Instant::now() < deadline,
            "PostgreSQL does not answer on its published port: {error}"
        );
        sleep(Duration::from_millis(100)).await;
    }
    Some(PostgresFixture {
        port,
        _container: container,
        _slot: slot,
    })
}
