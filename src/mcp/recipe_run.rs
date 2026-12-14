//! Running one native command of a recipe profile: the executor.
//!
//! The recipe's vector decides every setting. This module reads it through the
//! interpreter, loads the project it describes in a fresh Frama-C process,
//! runs the proof or the smoke probe it asks for, and judges the run against
//! the gate the vector carries. It never fills in a setting the vector left
//! out except WP's own defaults, and says which it applied.

use super::*;
use crate::mcp::server::analysis::printed_source_options;
use crate::mcp::server::recipe::{
    check_expectations, interpret, recipe_identity, recipe_result, ExpectationFailure, Interpreted,
    Observed, RunSettings,
};
use crate::state::{deviated_argv, RecipeRun};

/// What WP itself uses when the vector says nothing, per frama-c -wp-help on
/// 33.0. Stated here so a run is deterministic and the result can print them.
const WP_DEFAULT_TIMEOUT_SECONDS: u32 = 2;
const WP_DEFAULT_MODEL: &str = "Typed";
const WP_DEFAULT_PROVER: &str = "alt-ergo";

/// The smoke probe's own timeout when the vector has none, which is not WP's.
const SMOKE_PROBE_DEFAULT_TIMEOUT_SECONDS: u32 = 10;

/// Everything decided before any state changes.
struct Prepared {
    run: RecipeRun,
    interpreted: Interpreted,
    options: ProjectLoadOptions,
    identity: serde_json::Value,
    defaults_applied: serde_json::Value,
}

impl Prepared {
    fn settings(&self) -> &RunSettings {
        &self.interpreted.settings
    }
}

/// The caller parameters a recipe run refuses, by name. The vector already
/// states each of these, and a second statement of one is a way for the run to
/// differ from the command it is meant to reproduce.
fn refused_parameters(params: &RunWpParams) -> Vec<&'static str> {
    let RunWpParams {
        functions: _,
        prover,
        provers,
        timeout,
        par,
        steps,
        model,
        prop,
        smoke,
        check_memory_model,
        smoke_probe: _,
        cache,
        cancel: _,
        drain_timeout_seconds,
        retry_unproved,
        verify_profile: _,
        run: _,
        recipe_identity: _,
    } = params;
    [
        ("prover", prover.is_some()),
        ("provers", provers.is_some()),
        ("timeout", timeout.is_some()),
        ("par", par.is_some()),
        ("steps", steps.is_some()),
        ("model", model.is_some()),
        ("prop", prop.is_some()),
        ("smoke", smoke.is_some()),
        ("check_memory_model", check_memory_model.is_some()),
        ("cache", cache.is_some()),
        ("drain_timeout_seconds", drain_timeout_seconds.is_some()),
        ("retry_unproved", retry_unproved.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, set)| set.then_some(name))
    .collect()
}

/// The load options a run's settings describe. The unsigned checks are on only
/// when the vector turns both on, which is what the native command does; this
/// server's own default of checking them would add goals the gate never had.
fn load_options(settings: &RunSettings) -> ProjectLoadOptions {
    ProjectLoadOptions {
        include_paths: settings.include_paths.clone(),
        defines: settings.defines.clone(),
        machdep: settings.machdep.clone(),
        rte: settings.rte,
        unsigned_rte_skipped: !(settings.warn_unsigned_overflow && settings.warn_unsigned_downcast),
        pointer_rte_requested: settings.warn_invalid_pointer,
        inline_calls: settings.inline_calls.clone(),
        ..ProjectLoadOptions::default()
    }
}

/// The failure a probe's output counts as, or None when it measured nothing.
fn smoke_observation(probe: &serde_json::Value) -> Observed {
    let ran = probe["ran"].as_bool() == Some(true);
    let measured = ran && probe["total"].is_u64();
    let failed = probe["failed"].as_array().map(Vec::len);
    let classified = probe["failed_detail"].as_array().map(|detail| {
        detail.iter().filter(|d| d["kind"] == "unreachable_code").count()
    });
    Observed {
        complete: ran,
        goals: probe["total"].as_u64().unwrap_or(0) as usize,
        valid: probe["passed"].as_u64().unwrap_or(0) as usize,
        smoke_failed: if measured { failed } else { None },
        smoke_unreachable_classified: if measured { classified } else { None },
    }
}

/// Goals and valid goals of a run, read off its receipt, which is trimmed to
/// counts past a size.
fn proof_observation(response: &serde_json::Value) -> Observed {
    let receipt = &response["proof_receipt"];
    let (goals, valid) = match receipt["goals"].as_array() {
        Some(list) => (
            list.len(),
            list.iter().filter(|g| g["status"].as_str().is_some_and(crate::mcp::status::is_proved)).count(),
        ),
        None => {
            let trimmed = &receipt["goals_trimmed"];
            let valid = trimmed["by_status"]
                .as_object()
                .map(|by| {
                    by.iter()
                        .filter(|(status, _)| crate::mcp::status::is_proved(status))
                        .filter_map(|(_, n)| n.as_u64())
                        .sum::<u64>() as usize
                })
                .unwrap_or(0);
            (trimmed["count"].as_u64().unwrap_or(0) as usize, valid)
        }
    };
    Observed {
        complete: response["drained"].as_bool() == Some(true),
        goals,
        valid,
        ..Observed::default()
    }
}

impl FramaCMcpServer {
    /// Run one native command of a recipe profile.
    ///
    /// Requires: params.verify_profile names a registered recipe profile and
    /// params.run one of its runs; no proof parameter is set beside them.
    /// Ensures: the project was loaded in a fresh process from the vector's own
    /// options, the run it asks for executed, and the result carries a recipe
    /// block whose evidence is true only if the run executed, the vector was
    /// applied as written (apart from listed inert omissions) and the gate held.
    /// A refusal before the load changes no state; a failed load is reported
    /// in the block with executed false.
    pub(super) async fn run_recipe(&self, params: RunWpParams) -> Result<CallToolResult, McpError> {
        let prepared = self.prepare_recipe_run(&params).await?;

        // Same order as reload_project, and the project-lock check repeated
        // under the locks for the same reason it is there.
        let _wp_guard = self.main_wp_lock.lock().await;
        self.refuse_run_wp_while_project_locked().await?;
        if let Err(error) = self.load_for_recipe(&prepared).await {
            return Ok(json_result(recipe_not_run(&prepared, &error)));
        }

        let smoke = prepared.settings().smoke;
        let (mut response, observed) = if smoke {
            self.recipe_smoke_run(&prepared).await?
        } else {
            let response = self.recipe_proof_run(&prepared).await?;
            let observed = proof_observation(&response);
            (response, observed)
        };
        let expect = &prepared.run.expect;
        let failures: Vec<ExpectationFailure> = check_expectations(expect, smoke, &observed);
        response["recipe"] = recipe_result(
            &prepared.identity,
            &prepared.interpreted,
            &prepared.run.deviations,
            expect,
            Some(&observed),
            &failures,
            prepared.defaults_applied.clone(),
        );
        Ok(json_result(response))
    }

    /// Validate and interpret without touching any state.
    async fn prepare_recipe_run(&self, params: &RunWpParams) -> Result<Prepared, McpError> {
        let invalid = |message: String| McpError::invalid_params(message, None);
        let Some(profile_name) = params.verify_profile.as_deref() else {
            return Err(invalid("run needs verify_profile naming the recipe profile".to_string()));
        };
        let run_name = params.run.as_deref().unwrap_or_default();
        let refused = refused_parameters(params);
        if !refused.is_empty() {
            return Err(invalid(format!(
                "a recipe run takes its settings from the vector, so {} cannot be set beside run",
                refused.join(", ")
            )));
        }
        let (root, run) = {
            let state = self.state.read().await;
            let profile = state.recipe_profiles.get(profile_name).ok_or_else(|| {
                invalid(format!(
                    "no recipe profile named \"{profile_name}\". Recipe profiles: {}",
                    state.recipe_profiles.keys().cloned().collect::<Vec<_>>().join(", ")
                ))
            })?;
            let run = profile.runs.iter().find(|r| r.name == run_name).cloned().ok_or_else(|| {
                invalid(format!(
                    "recipe profile \"{profile_name}\" has no run \"{run_name}\". Runs: {}",
                    profile.runs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>().join(", ")
                ))
            })?;
            (profile.root.clone(), run)
        };
        let at = format!("profile \"{profile_name}\", run \"{run_name}\"");
        let executed = deviated_argv(&run.argv, &run.deviations).map_err(|e| invalid(format!("{at}: {e}")))?;
        let omitted: Vec<_> = run.inert_omissions.clone();
        let interpreted =
            interpret(&executed, &root, &omitted).map_err(|e| invalid(format!("{at}: {e}")))?;
        let settings = &interpreted.settings;
        if settings.files.is_empty() {
            return Err(invalid(format!("{at}: the vector names no source file after deviations")));
        }
        if let Some(asked) = &params.functions {
            let same = crate::mcp::server::analysis::profile_covers_exactly(asked, &settings.functions);
            if !same {
                return Err(invalid(format!(
                    "{at}: functions {asked:?} differ from the vector's -wp-fct list {:?}; \
                     leave functions out, the vector decides",
                    settings.functions
                )));
            }
        }
        let options = load_options(settings);
        crate::mcp::server::project::validate_project_options(&options)?;
        let defaults_applied = defaults_applied(settings);
        let identity = recipe_identity(
            profile_name,
            run_name,
            &run.argv,
            &executed,
            &run.deviations,
            &run.inert_omissions,
        );
        Ok(Prepared { run, interpreted, options, identity, defaults_applied })
    }

    /// A fresh process, so no setting an earlier run left in WP or the kernel
    /// can reach this one. The caller holds main_wp_lock; the EVA lock is
    /// taken here and released when the load is done, as reload_project holds
    /// it only through the load.
    async fn load_for_recipe(&self, prepared: &Prepared) -> Result<(), McpError> {
        let _eva_guard = self.main_eva_lock.lock().await;
        self.refuse_run_wp_while_project_locked().await?;
        if let Some(live) = self.main_frama_c_state.lock().await.as_mut() {
            live.poisoned = true;
        }
        let files = prepared.settings().files.clone();
        self.load_project_locked(Some(files), prepared.options.clone(), None, None)
            .await
            .map(|_| ())
    }

    /// The proof run: the vector's settings through the one transaction every
    /// main-instance run_wp uses, with WP's own defaults where it is silent.
    async fn recipe_proof_run(&self, prepared: &Prepared) -> Result<serde_json::Value, McpError> {
        let settings = prepared.settings();
        let provers = if settings.provers.is_empty() {
            WP_DEFAULT_PROVER.to_string()
        } else {
            settings.provers.join(",")
        };
        let run_params = RunWpParams {
            functions: (!settings.functions.is_empty()).then(|| settings.functions.clone()),
            prover: Some(provers),
            timeout: Some(settings.timeout.unwrap_or(WP_DEFAULT_TIMEOUT_SECONDS)),
            model: Some(settings.model.clone().unwrap_or_else(|| WP_DEFAULT_MODEL.to_string())),
            prop: settings.prop.clone(),
            recipe_identity: Some(prepared.identity.clone()),
            ..RunWpParams::default()
        };
        self.run_wp_value_locked(run_params, None, None).await
    }

    /// The smoke run: the probe over the session's printed AST and nothing
    /// else. No proof pass runs, so no guards come from one and nothing is
    /// proved; the probe's own settings carry the vector's provers, timeout and
    /// dead-call flag.
    async fn recipe_smoke_run(
        &self,
        prepared: &Prepared,
    ) -> Result<(serde_json::Value, Observed), McpError> {
        let settings = prepared.settings();
        let client = self.require_client().await?;
        let source = client.print_source().await.map_err(McpError::from)?;
        let _slot = self.parse_probe_slots.clone().acquire_owned().await.ok();
        let (path, _dir) = crate::mcp::server::analysis::write_ast_source_file(&source, "frama-c-mcp-recipe-smoke-")
            .map_err(|e| McpError::internal_error(format!("the printed AST could not be written: {e}"), None))?;
        let probe_options = printed_source_options(&prepared.options);
        let run = json!({
            "provers": {"effective": settings.provers},
            "timeout_seconds": {"effective": settings.timeout},
        });
        let probe = crate::mcp::server::wpcli::run_wp_smoke_probe(
            &self.frama_c_path,
            crate::mcp::server::wpcli::SmokeProbeRequest {
                files: std::slice::from_ref(&path),
                project_options: &probe_options,
                rte: settings.rte,
                model: settings.model.as_deref(),
                functions: &settings.functions,
                dead_call: settings.smoke_dead_call,
                run: &run,
            },
        )
        .await;
        let observed = smoke_observation(&probe);
        Ok((json!({"smoke_probe": probe}), observed))
    }
}

/// The settings a run took from WP instead of from its vector.
fn defaults_applied(settings: &RunSettings) -> serde_json::Value {
    let mut defaults = serde_json::Map::new();
    if settings.timeout.is_none() {
        let seconds = if settings.smoke { SMOKE_PROBE_DEFAULT_TIMEOUT_SECONDS } else { WP_DEFAULT_TIMEOUT_SECONDS };
        defaults.insert("timeout_seconds".to_string(), json!(seconds));
    }
    if !settings.smoke && settings.model.is_none() {
        defaults.insert("model".to_string(), json!(WP_DEFAULT_MODEL));
    }
    if !settings.smoke && settings.provers.is_empty() {
        defaults.insert("prover".to_string(), json!(WP_DEFAULT_PROVER));
    }
    serde_json::Value::Object(defaults)
}

/// The answer for a load that failed: the recipe block with executed false.
fn recipe_not_run(prepared: &Prepared, error: &McpError) -> serde_json::Value {
    let mut response = json!({"ok": false, "error": error.message});
    response["recipe"] = recipe_result(
        &prepared.identity,
        &prepared.interpreted,
        &prepared.run.deviations,
        &prepared.run.expect,
        None,
        &[],
        prepared.defaults_applied.clone(),
    );
    response
}
