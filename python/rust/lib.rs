#![forbid(unsafe_code)]

//! CPython entry points for the Rust manifest and single-agent runtime.

use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

use agentplane::{
    core::{Digest, RunId, RuntimeError, SourceId, Tainted},
    journal::{JournalStore, Record},
    manifest::Manifest,
    model::env,
    runtime::{Agent, RunTerms, Runtime, replay_only},
    store::RedbStore,
};
use pyo3::{
    create_exception,
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
};
use serde_json::{Value, json};

create_exception!(pyagentplane._native, ManifestError, PyValueError);
create_exception!(pyagentplane._native, InputError, PyValueError);
create_exception!(pyagentplane._native, ExecutionError, PyRuntimeError);
create_exception!(pyagentplane._native, StoreError, ExecutionError);

const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

fn parse_manifest(text: &str) -> PyResult<(Manifest, Option<jsonschema::Validator>)> {
    if text.len() > MAX_DOCUMENT_BYTES {
        return Err(ManifestError::new_err("manifest exceeds 1 MiB"));
    }
    let manifest = Manifest::parse(text).map_err(|e| ManifestError::new_err(e.to_string()))?;
    let contract = manifest
        .input_schema()
        .map(jsonschema::validator_for)
        .transpose()
        .map_err(|error| ManifestError::new_err(format!("invalid spec.input.schema: {error}")))?;
    Ok((manifest, contract))
}

#[pyfunction]
fn validate_manifest(py: Python<'_>, manifest: &str) -> PyResult<String> {
    py.detach(|| {
        let (manifest, _) = parse_manifest(manifest)?;
        let digest = manifest
            .digest()
            .map_err(|e| ManifestError::new_err(e.to_string()))?;
        Ok(json!({
            "name": manifest.metadata.name,
            "capabilities": manifest.spec.capabilities.provides,
            "digest": digest.to_hex(),
        })
        .to_string())
    })
}

fn runtime_error(error: RuntimeError) -> PyErr {
    match error {
        RuntimeError::Store(store) => StoreError::new_err(store.to_string()),
        other => ExecutionError::new_err(other.to_string()),
    }
}

fn executor() -> PyResult<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ExecutionError::new_err(e.to_string()))
}

fn parse_input(text: &str) -> PyResult<Value> {
    if text.len() > MAX_DOCUMENT_BYTES {
        return Err(InputError::new_err("input JSON exceeds 1 MiB"));
    }
    let input = serde_json::from_str(text)
        .map_err(|e| InputError::new_err(format!("invalid input JSON: {e}")))?;
    // serde_json accepts an overflowing integer by rounding it to f64. Check
    // integer tokens in the already syntax-checked JSON before journaling.
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => {
                at += 1;
                while bytes[at] != b'"' {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = at;
                while at < bytes.len()
                    && matches!(bytes[at], b'0'..=b'9' | b'.' | b'+' | b'-' | b'e' | b'E')
                {
                    at += 1;
                }
                let token = &text[start..at];
                if !token.contains(['.', 'e', 'E'])
                    && token.parse::<i64>().is_err()
                    && token.parse::<u64>().is_err()
                {
                    return Err(InputError::new_err(
                        "JSON integer exceeds the runtime's 64-bit range",
                    ));
                }
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    Ok(input)
}

#[pyfunction(signature = (manifest, input_json, store=None, capability=None, allow_live_providers=false))]
fn run_manifest(
    py: Python<'_>,
    manifest: &str,
    input_json: &str,
    store: Option<PathBuf>,
    capability: Option<&str>,
    allow_live_providers: bool,
) -> PyResult<String> {
    py.detach(|| {
        let (manifest, contract) = parse_manifest(manifest)?;
        if manifest.spec.execution.is_none() {
            return Err(ExecutionError::new_err(
                "this single-agent runner requires spec.execution",
            ));
        }
        let provides = &manifest.spec.capabilities.provides;
        let capability = match (capability, provides.as_slice()) {
            (Some(name), _) if provides.iter().any(|entry| entry == name) => name,
            (Some(name), _) => {
                return Err(ExecutionError::new_err(format!(
                    "manifest does not provide capability '{name}'"
                )));
            }
            (None, [only]) => only,
            (None, _) => {
                return Err(ExecutionError::new_err(
                    "select a capability from spec.capabilities.provides",
                ));
            }
        };
        let value = parse_input(input_json)?;
        if let Some(contract) = contract
            && let Err(error) = contract.validate(&value)
        {
            // The schema belongs to the manifest; the instance may contain secrets.
            return Err(InputError::new_err(format!(
                "input does not satisfy spec.input.schema at schema pointer '{}'",
                error.schema_path()
            )));
        }
        let input = Tainted::from_source(value, SourceId::new("python:input"));

        executor()?.block_on(async {
            let providers: BTreeSet<_> = manifest
                .spec
                .models
                .iter()
                .flat_map(|models| [&models.privileged, &models.quarantined])
                .filter_map(Option::as_ref)
                .map(|role| role.provider.as_str())
                .collect();
            let mut drivers = Vec::new();
            for name in providers {
                if name != "fake" && !allow_live_providers {
                    return Err(ExecutionError::new_err(format!(
                        "provider '{name}' requires allow_live_providers=True"
                    )));
                }
                let driver = env::from_env(name).await.map_err(ExecutionError::new_err)?;
                drivers.push((name, driver));
            }
            let store = match store {
                Some(path) => RedbStore::open_shared(path),
                None => RedbStore::open_in_memory(),
            }
            .map_err(|e| StoreError::new_err(e.to_string()))?;
            let mut builder = Runtime::builder_on(Arc::new(store));
            for (name, driver) in drivers {
                builder = builder.provider(name, driver);
            }
            let plane = builder
                .agent(Agent::new(&manifest))
                .try_build()
                .map_err(|e| ExecutionError::new_err(e.to_string()))?;
            let outcome = plane
                .start(capability, input)
                .terms(RunTerms::default().correlated(capability, &[]))
                .run()
                .await
                .map_err(runtime_error)?;
            Ok(json!({
                "run_id": outcome.run_id.to_string(),
                "status": outcome.status.as_str(),
                "output": outcome.output.as_ref().map(Tainted::peek),
                "output_label": outcome.output.as_ref().map(Tainted::label),
                "chain_head": outcome.chain_head.to_hex(),
                "reason": outcome.reason(),
            })
            .to_string())
        })
    })
}

#[pyfunction]
fn replay_manifest(
    py: Python<'_>,
    manifest: &str,
    run_id: &str,
    store: PathBuf,
) -> PyResult<String> {
    py.detach(|| {
        let (manifest, _) = parse_manifest(manifest)?;
        let candidate_digest = manifest
            .digest()
            .map_err(|e| ManifestError::new_err(e.to_string()))?;
        let run = RunId::parse(run_id)
            .map_err(|e| ExecutionError::new_err(format!("invalid run ID: {e}")))?;
        executor()?.block_on(async {
            let store = Arc::new(
                RedbStore::open_read_only(store).map_err(|e| StoreError::new_err(e.to_string()))?,
            );
            let history = store
                .read(run, 1)
                .await
                .map_err(|e| StoreError::new_err(e.to_string()))?;
            if history.is_empty() {
                return Err(StoreError::new_err(format!(
                    "run {run} does not exist in this journal"
                )));
            }
            // Verify even a suspended or externally terminated history, which
            // can return a partial verdict before strict execution begins.
            Record::verify_chain(&history, Digest::ZERO)
                .map_err(|e| StoreError::new_err(e.to_string()))?;
            let builder = replay_only::wire(
                Runtime::builder_on(store),
                std::slice::from_ref(&manifest),
                &history,
            );
            let plane = builder
                .agent(Agent::new(&manifest))
                .try_build()
                .map_err(|e| ExecutionError::new_err(e.to_string()))?;
            let report = plane.verify(run).await.map_err(runtime_error)?;
            let recorded = report.recorded.as_ref().map(|identity| identity.digest);
            let exact = recorded == Some(candidate_digest);
            let (verdict, diagnostics) = if report.is_verified() && !exact {
                (
                    "cannot_replay",
                    "Strict replay reproduced the recorded effects and ending, but the journal does not identify the supplied manifest as the admitted declaration.".to_owned(),
                )
            } else {
                let verdict = if report.is_verified() {
                    "verified"
                } else if report.is_diverged() {
                    "diverged"
                } else {
                    "cannot_replay"
                };
                (verdict, report.to_string())
            };
            Ok(json!({
                "run_id": run.to_string(),
                "verdict": verdict,
                "diagnostics": diagnostics,
                "recorded_digest": recorded.map(|digest| digest.to_hex()),
                "candidate_digest": candidate_digest.to_hex(),
            })
            .to_string())
        })
    })
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("InputError", module.py().get_type::<InputError>())?;
    module.add("ManifestError", module.py().get_type::<ManifestError>())?;
    module.add("ExecutionError", module.py().get_type::<ExecutionError>())?;
    module.add("StoreError", module.py().get_type::<StoreError>())?;
    module.add_function(wrap_pyfunction!(validate_manifest, module)?)?;
    module.add_function(wrap_pyfunction!(run_manifest, module)?)?;
    module.add_function(wrap_pyfunction!(replay_manifest, module)?)?;
    Ok(())
}
