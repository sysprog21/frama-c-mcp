use super::*;

fn reload_health_error(request: &str, error: FramaCError) -> McpError {
    McpError::internal_error(
        format!("reload health check failed at {request}: {error}"),
        Some(json!({
            "kind": "ReloadHealthCheckFailed",
            "request": request,
            "message": error.to_string(),
            "retryable": true,
        })),
    )
}

async fn reload_health_get(
    client: &FramaCClient,
    request: &str,
    data: serde_json::Value,
) -> Result<serde_json::Value, McpError> {
    client
        .get(request, data)
        .await
        .map_err(|error| reload_health_error(request, error))
}

// Holds fetch_lock across the pair: these are the same process-global cursors
// every other reader uses, and a health check that bypasses the lock can split
// one cursor with a concurrent reader (measured: 2 of 50 concurrent counts
// reads came back empty mid-reload before this). The guard is taken directly
// rather than via client.reload_fetch so each step's error keeps its own
// request label.
async fn reload_health_fetch_all(
    client: &FramaCClient,
    reload_request: &str,
    fetch_request: &str,
) -> Result<Vec<serde_json::Value>, McpError> {
    let _guard = client.fetch_guard().await;
    client
        .get(reload_request, json!(null))
        .await
        .map_err(|error| reload_health_error(reload_request, error))?;
    client
        .fetch_all(fetch_request)
        .await
        .map_err(|error| reload_health_error(fetch_request, error))
}

struct AstReloadHealth {
    functions: Vec<serde_json::Value>,
    payload: serde_json::Value,
}

const AST_DIAGNOSTIC_SAMPLE: usize = 20;

/// The two categories a dropped soundness assumption arrives under. Public
/// because analysis.rs classifies them into check codes and has to name the
/// same strings this module reads off the log.
pub const ASM_CLOBBER: &str = "kernel:asm:clobber";
pub const ATTRS_UNKNOWN: &str = "kernel:attrs:unknown";
const ATTRIBUTE_PREFIX: &str = "Ignoring unknown attribute:";
const AST_SOUNDNESS_CATEGORIES: [&str; 2] = [ASM_CLOBBER, ATTRS_UNKNOWN];

fn log_location(source: &str, cwd: &Path) -> serde_json::Value {
    let source = source.trim().trim_end_matches(':').trim();
    if source.is_empty() {
        return json!({"unresolved": true});
    }

    // Frama-C prints "path", "path:line" or "path:line:column", so the numbers
    // come off the end one at a time and what is left is the path. A trailing
    // field that is not a number means the whole string is the path: a path can
    // carry a colon.
    let (source, line, column) = match trailing_number(source) {
        None => (source, None, None),
        Some((head, last)) => match trailing_number(head) {
            Some((head, line)) => (head, Some(line), Some(last)),
            None => (head, Some(last), None),
        },
    };
    let path = Path::new(source);
    let path = if path.is_absolute() { path.to_path_buf() } else { cwd.join(path) };
    json!({"file": path, "line": line, "column": column})
}

/// Summarize Warning records from the log slice that built the current AST.
/// The server protocol loses boot-time messages, while this file is
/// append-only.
///
/// The window is the process's boot parse, from byte zero to the length
/// stdout had when the socket appeared, and it is complete for two reasons
/// that no later window has. Frama-C suppresses a warn-once category for the
/// life of the process, so a reparse cannot re-emit one. And the log is
/// process-wide, so a call running alongside a reparse would put its own
/// warnings in the same range; nothing can be in flight before the socket
/// exists. ensure_main_spawned is what keeps this true, by respawning rather
/// than reparsing whenever the record would stop answering for the file set.
///
/// Measured on Frama-C 33. A warning is one line or two, and which it is
/// depends on the path length against the margin rather than on anything this
/// server chose: "[kernel:attrs:unknown] a.c:1: Warning: Ignoring unknown
/// attribute: __q__" fits, while the same warning under a longer path breaks
/// after "Warning:" and indents the text onto the next line. Reading only the
/// second shape counted zero unknown attributes for every project with short
/// paths.
///
/// The tag is found by tag_bounds rather than by either end of the line,
/// because a directory name can carry brackets on either side of it.
pub fn ast_parse_diagnostics(log: &[u8], end: u64, cwd: &Path) -> serde_json::Value {
    let end = usize::try_from(end).unwrap_or(usize::MAX).min(log.len());

    // Counted in full, sampled up to the cap. A program with ten thousand
    // clobber sites is ten thousand increments rather than ten thousand JSON
    // objects and paths that the cap below would throw away: the count is the
    // soundness claim, and the sample is the evidence a reader can follow.
    let mut categories: BTreeMap<String, (usize, Vec<serde_json::Value>)> = BTreeMap::new();
    let mut record = |category: &str, source: &str| {
        let entry = categories.entry(category.to_string()).or_default();
        entry.0 += 1;
        if entry.1.len() < AST_DIAGNOSTIC_SAMPLE {
            entry.1.push(log_location(source, cwd));
        }
    };

    // The attributes are keyed by name because the count is distinct names, so
    // this map is bounded by the program's attribute vocabulary rather than by
    // its size. The location stays unparsed until the name is known to be new.
    let mut attributes: BTreeMap<String, &str> = BTreeMap::new();
    let mut pending_attribute: Option<&str> = None;
    let text = String::from_utf8_lossy(&log[..end]);
    for line in text.lines() {
        match warning_line_fields(line) {
            // The name sits on this line when it fits and wraps onto the next
            // when it does not, and which of the two happens is a function of
            // the path length and the margin rather than of anything this
            // server controls. Measured on Frama-C 33: "a.c:1" keeps "__q__" on
            // the tag line, while the same attribute under "tests/fixtures/..."
            // wraps.
            Some((category, source)) if category == ATTRS_UNKNOWN => {
                match line.split_once(ATTRIBUTE_PREFIX) {
                    Some((_, name)) => {
                        attributes.entry(name.trim().to_string()).or_insert(source);
                        pending_attribute = None;
                    }
                    None => pending_attribute = Some(source),
                }
            }

            // Any other warning ends the wrap: what follows it belongs to that
            // warning, so an attribute name arriving later is not this one's.
            Some((category, source)) => {
                record(category, source);
                pending_attribute = None;
            }

            // Untagged, so a continuation line if it names an attribute. It is
            // counted even with no pending location, because the count is the
            // soundness claim and a location this server could not pin is a
            // worse answer than an unpinned one, not a reason to drop it. An
            // empty source is what log_location reads as unresolved.
            None => {
                if let Some((_, name)) = line.split_once(ATTRIBUTE_PREFIX) {
                    let source = pending_attribute.take().unwrap_or("");
                    attributes.entry(name.trim().to_string()).or_insert(source);
                }
            }
        }
    }
    for (name, source) in attributes {
        let entry = categories.entry(ATTRS_UNKNOWN.to_string()).or_default();
        entry.0 += 1;
        if entry.1.len() < AST_DIAGNOSTIC_SAMPLE {
            entry.1.push(json!({"attribute": name, "location": log_location(source, cwd)}));
        }
    }

    // Present with a zero count rather than absent, so a caller reads "Frama-C
    // dropped nothing here" instead of having to guess why a key is missing.
    for category in AST_SOUNDNESS_CATEGORIES {
        categories.entry(category.to_string()).or_default();
    }
    let categories = categories
        .into_iter()
        .map(|(category, (count, locations))| {
            let count_unit = if category == ATTRS_UNKNOWN {
                "distinct_attribute_names"
            } else {
                "sites"
            };
            (
                category,
                json!({
                    "count": count,
                    "count_unit": count_unit,
                    "locations_omitted": count - locations.len(),
                    "locations": locations,
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    json!({"categories": categories})
}

/// The string without its trailing ":<number>" field, and that number.
fn trailing_number(source: &str) -> Option<(&str, u64)> {
    let (head, last) = source.rsplit_once(':')?;
    Some((head, last.parse().ok()?))
}

/// The category and the unparsed source location of one warning line, or None
/// when the line is not one: feedback carries a tag too, as in
/// "[kernel:pp:compilation-db] using compilation database:", and only a
/// warning carries the "Warning:" token.
///
/// The tag is the first bracketed group at a field boundary before the token,
/// scanning left to right. Neither end of the line is a safe anchor: a
/// directory name can carry brackets on either side of the tag.
///
/// The location is handed back as the text Frama-C printed rather than as a
/// parsed one, so a caller that is only going to count this warning never pays
/// for the path it will not keep.
fn warning_line_fields(line: &str) -> Option<(&str, &str)> {
    // The first "Warning:" with a tag before it, not the first one on the line.
    // A path may carry the token, as in "src/Warning:x/a.c:3:", and stopping
    // there leaves a head with no tag in it, which dropped the warning
    // entirely. Earliest rather than latest, because the message that follows
    // the real marker may quote the token too, and a head that reaches into the
    // message reads its text as a location.
    let mut from = 0;
    let (head, open, close) = loop {
        let at = from + line[from..].find("Warning:")?;
        let head = &line[..at];
        match tag_bounds(head) {
            Some((open, close)) => break (head, open, close),
            None => from = at + 1,
        }
    };

    // Whichever side of the tag the location was printed on. Both sides are
    // taken because Frama-C puts it after the tag and nothing promises that.
    let before = head[..open].trim().trim_end_matches(':').trim();
    let after = head[close + 1..].trim().trim_end_matches(':').trim();
    let source = if before.is_empty() { after } else { before };
    Some((&head[open + 1..close], source))
}

/// Byte offsets of the "[" and "]" around the first plugin:category tag.
///
/// A tag holds a colon and no whitespace, and is a whitespace-separated field
/// of its own. Both sides of that have to be checked: a path segment carrying
/// a colon, as in "[team:api]/a.c:3:", is a field boundary on its left when the
/// path is relative and starts with it, so only the character after the bracket
/// tells the two apart.
fn tag_bounds(head: &str) -> Option<(usize, usize)> {
    let mut from = 0;
    while let Some(open) = head[from..].find('[') {
        let open = from + open;
        let close = open + head[open..].find(']')?;
        let candidate = &head[open + 1..close];
        let tail = &head[close + 1..];
        if (open == 0 || head[..open].ends_with(char::is_whitespace))
            && (tail.is_empty() || tail.starts_with(char::is_whitespace))
            && candidate.contains(':')
            && !candidate.contains(char::is_whitespace)
        {
            return Some((open, close));
        }

        // Past the rejected "[", not past the "]" it was paired with. That
        // bracket may be the real tag's, as in "src/[dir/a.c:3:
        // [kernel:asm:clobber]", where the first "[" is unmatched inside the
        // path and pairs with the tag's own closing bracket. Skipping to it
        // stepped over the tag and dropped the warning.
        from = open + 1;
    }
    None
}

/// The boot parse's own bytes, rather than the whole log. Frama-C keeps
/// writing to this file for the life of the process, so a read of all of it
/// grows with the proof while the window that gets parsed does not. The read
/// is still bounded by end inside ast_parse_diagnostics, which answers for a
/// slice a caller passes rather than for whatever this handed it.
fn read_parse_window(path: &Path, end: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut window = Vec::new();
    std::fs::File::open(path)?.take(end).read_to_end(&mut window)?;
    Ok(window)
}

/// The parse record when there is none. No categories, because an absent key
/// is the only honest answer: a zero would say the front end dropped nothing,
/// which is exactly what has not been established. One constructor, so that
/// invariant is stated once rather than honored by convention.
pub fn parse_log_unavailable(reason: String) -> serde_json::Value {
    json!({"unavailable": reason, "categories": {}})
}

/// The record for a spawn log this server could not read.
pub fn unreadable_parse_log(path: &Path, error: &std::io::Error) -> serde_json::Value {
    parse_log_unavailable(format!(
        "cannot read the Frama-C stdout log at {}: {error}",
        path.display()
    ))
}

async fn ast_reload_health(
    client: &FramaCClient,
    parse_diagnostics: serde_json::Value,
) -> Result<AstReloadHealth, McpError> {
    let files = reload_health_get(client, "kernel.ast.getFiles", json!(null)).await?;
    let functions = reload_health_fetch_all(
        client,
        "kernel.ast.reloadFunctions",
        "kernel.ast.fetchFunctions",
    )
    .await?;
    let globals = reload_health_fetch_all(
        client,
        "kernel.ast.reloadGlobals",
        "kernel.ast.fetchGlobals",
    )
    .await?;
    let properties = reload_health_fetch_all(
        client,
        "kernel.properties.reloadStatus",
        "kernel.properties.fetchStatus",
    )
    .await?;

    let payload = json!({
        "checked": true,
        "requests": {
            "get_files": "kernel.ast.getFiles",
            "reload_functions": "kernel.ast.reloadFunctions",
            "fetch_functions": "kernel.ast.fetchFunctions",
            "reload_globals": "kernel.ast.reloadGlobals",
            "fetch_globals": "kernel.ast.fetchGlobals",
            "reload_properties": "kernel.properties.reloadStatus",
            "fetch_properties": "kernel.properties.fetchStatus",
        },
        "files_count": files.as_array().map_or(0, |items| items.len()),
        "functions_count": functions.len(),
        "globals_count": globals.len(),
        "properties_count": properties.len(),
        "parse_diagnostics": parse_diagnostics,
    });
    Ok(AstReloadHealth { functions, payload })
}

/// How many stale marker pairs a reload_project reply lists: three by default
/// and twenty under detail "full". The count beside them says the rest.
pub fn stale_marker_sample_size(detail: Option<Detail>) -> usize {
    if detail.unwrap_or_default().is_full() {
        20
    } else {
        3
    }
}

#[tool_router(router = project_router, vis = "pub(crate)")]
impl FramaCMcpServer {
    #[tool(description = "Run environment, capability, and Frama-C request compatibility checks before verification. canary=true additionally proves the backend can still tell a known bug from its fix, in a separate Frama-C process that does not touch the loaded project.")]
    async fn self_check(
        &self,
        Parameters(params): Parameters<SelfCheckParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut result = self.self_check_payload().await;
        if params.canary.unwrap_or(false) {
            result["canary"] = self.canary_payload().await;
        }
        Ok(json_result(result))
    }

    /// Register what the build system says, then resolve the name a caller
    /// gave, returning the profile and the report of what it supplied.
    ///
    /// Registration happens first so one call can both hand over the profiles
    /// and load under one of them.
    async fn resolve_verify_profile(
        &self,
        params: &ReloadProjectParams,
    ) -> Result<(Option<crate::state::VerificationProfile>, Option<serde_json::Value>), McpError>
    {
        // Registered and resolved under one guard. Dropping it between the two
        // leaves a window where a second caller replaces the set, and this call
        // then loads another target's model or is refused over a name it just
        // registered itself. Parsed before the guard, so a malformed set is
        // refused without having replaced anything.
        let registering = params
            .verify_profiles
            .as_ref()
            .map(crate::state::parse_profile_registry)
            .transpose()
            .map_err(|e| McpError::invalid_params(e, None))?;
        let profile = {
            let mut state = self.state.write().await;
            if let Some(parsed) = registering {
                // Both maps replaced together: a registry is one document, so
                // a name dropped from it must not survive in the other map.
                state.verification_profiles = parsed.legacy;
                state.recipe_profiles = parsed.recipe;
                state.verification_profiles_source = params.verify_profiles_source.clone();
            }
            match &params.verify_profile {
                Some(name) => Some(
                    state
                        .verification_profiles
                        .get(name)
                        .cloned()
                        .ok_or_else(|| unknown_verify_profile(name, &state))?,
                ),
                None => None,
            }
        };

        // The profile supplies what the caller did not. An explicit value wins,
        // because deviating on purpose is a thing to be able to do; what the
        // response reports is which of the two each value came from.
        let profile_used = profile.as_ref().map(|profile| {
            json!({
                "name": params.verify_profile,
                "sources": profile.sources,
                "model": profile.model,
                "machdep": profile.machdep,

                // What the profile had to say about the load, so a reader can
                // see that these came from the target rather than from a
                // default. Each of them changes which obligations exist, which
                // makes them the settings most worth attributing.
                "rte": profile.rte,
                "isystem_paths": profile.isystem_paths,
                "nostdinc": profile.nostdinc,
                "reproduce": profile.reproduce,
            })
        });
        Ok((profile, profile_used))
    }

    /// What this call loads: the file set it names and the flags it loads them
    /// under.
    ///
    /// Split out of reload_project because it is the one part that answers from
    /// its arguments alone: no lock, no client, no process. The rest of that
    /// function is a sequence over the live instance, which is why the length
    /// ceiling had nowhere else to give.
    ///
    /// The caller wins in every field, then the profile, then the type's own
    /// default. That order is what makes loading a target by name bring the
    /// target's settings with it rather than silently defaulting to a load the
    /// target was never proved under.
    fn requested_load(
        params: &mut ReloadProjectParams,
        profile: Option<&crate::state::VerificationProfile>,
    ) -> Result<(Option<Vec<String>>, ProjectLoadOptions), McpError> {
        // The profile's sources are what "load this target" means, and they
        // stand in only where the caller named none.
        let requested_files = params.files.clone().or_else(|| {
            profile
                .filter(|profile| !profile.sources.is_empty())
                .map(|profile| profile.sources.clone())
        });

        let flag = |explicit: Option<bool>,
                    pick: fn(&crate::state::VerificationProfile) -> Option<bool>| {
            explicit.or_else(|| profile.and_then(pick)).unwrap_or(false)
        };
        let list = |explicit: Option<Vec<String>>,
                    pick: fn(&crate::state::VerificationProfile) -> &Vec<String>| {
            explicit
                .unwrap_or_else(|| profile.map(|profile| pick(profile).clone()).unwrap_or_default())
        };

        let options = ProjectLoadOptions {
            include_paths: list(params.include_paths.take(), |p| &p.include_paths),
            defines: list(params.defines.take(), |p| &p.defines),
            force_includes: list(params.force_includes.take(), |p| &p.force_includes),
            machdep: params
                .machdep
                .take()
                .or_else(|| profile.and_then(|profile| profile.machdep.clone())),
            compilation_database: params.compilation_database.take(),
            rte: flag(params.rte, |p| p.rte),
            isystem_paths: list(params.isystem_paths.take(), |p| &p.isystem_paths),
            nostdinc: flag(params.nostdinc, |p| p.nostdinc),

            // Checked unless the call or the profile says otherwise: the only
            // flag here whose unset state means true.
            unsigned_rte_skipped: params
                .rte_unsigned
                .or_else(|| profile.and_then(|profile| profile.rte_unsigned))
                == Some(false),
            pointer_rte_requested: params
                .rte_pointer
                .or_else(|| profile.and_then(|profile| profile.rte_pointer))
                == Some(true),
            builtin_models: (params
                .builtin_models
                .or_else(|| profile.and_then(|profile| profile.builtin_models))
                == Some(true))
            .then(crate::mcp::server::builtin_models_digest),

            // Never a caller setting: only a recipe run names functions to
            // inline, and it sets the list on the options it builds.
            inline_calls: Vec::new(),
        };
        validate_project_options(&options)?;
        Ok((requested_files, options))
    }

    /// The file list this load names.
    ///
    /// Its own step because it is the one part of reload_project that answers
    /// from its arguments and the session's own record rather than from the
    /// live analyzer, and because the four cases below are a decision rather
    /// than a sequence.
    /// Takes the one option it needs rather than the whole load, so it is not
    /// a reader that has to be revisited when a field is added.
    async fn files_for_this_load(
        &self,
        requested_files: Option<Vec<String>>,
        compilation_database: Option<&CompileDatabase>,
    ) -> Result<Vec<String>, McpError> {
    // Determine file list:
    // - explicit files: use
    // - compilation database without files: load file entries from it
    // - None + already loaded: use the current files loaded by frama-c
    // - None + not loaded: error (cannot guess in lazy mode)
    //
    // Matched as a pair rather than guarded on is_some, so the database arm is
    // handed the database instead of re-fetching one the guard had already
    // found. A guard cannot bind, which is the whole reason the old arm had to
    // assert.
    let files = match (requested_files, compilation_database) {
        (Some(f), _) => f,
        (None, Some(database)) => compile_database_files(database)?,
        (None, None) => {
            let client_opt = self.client.lock().await.clone();
            match client_opt {
                Some(c) if c.is_poisoned() => {
                    // The dead transport cannot answer getFiles, so the file
                    // list comes from the session's cache of the last load
                    // instead. ensure_main_spawned reads the same flag and
                    // respawns, which is what makes the fallback a recovery
                    // rather than a stale answer.
                    let files = self
                        .main_frama_c_state
                        .lock()
                        .await
                        .as_ref()
                        .map(|s| s.files.clone())
                        .unwrap_or_default();
                    if files.is_empty() {
                        return Err(McpError::internal_error(
                            "the Frama-C transport is poisoned and no file list is cached; \
                             pass files explicitly to reload_project to recover",
                            Some(json!({
                                "kind": "TransportPoisoned",
                                "retryable": true,
                                "suggestion": {
                                    "tool": "reload_project",
                                    "args_example": { "files": ["/path/to/source.c"] }
                                }
                            })),
                        ));
                    }
                    files
                }
                Some(c) => {
                    let v = c
                        .get("kernel.ast.getFiles", json!(null))
                        .await
                        .map_err(McpError::from)?;
                    v.as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default()
                }
                None => return Err(no_project_loaded_error()),
            }
        }
    };

        Ok(files)
    }

    #[tool(
        description = "Reload C source files, reparse the AST, and refresh cached project state. \
        Existing EVA/WP results are invalidated. Set rte=true to restart Frama-C with generated runtime-error annotations."
    )]
    pub async fn reload_project(
        &self,
        Parameters(mut params): Parameters<ReloadProjectParams>,
    ) -> Result<CallToolResult, McpError> {
        // Check project lock
        if *self.project_locked.read().await {
            return Err(project_locked_error(
                "reload_project",
                "Project is locked. reload_project is blocked during Phase 2 to prevent annotation loss. \
                 If you are verifying in a sandbox, do NOT call reload_project; use create_sandbox or delete_sandbox instead. \
                 Call verify_program_step with lock_project=false first if this is the final main-project gate.",
            ));
        }

        let (profile, profile_used) = self.resolve_verify_profile(&params).await?;

        let (requested_files, project_options) =
            Self::requested_load(&mut params, profile.as_ref())?;

        // Serialized with run_wp on the main instance: the steps below read the
        // live instance (marker snapshot) and ensure_main_spawned can respawn
        // or re-parse the very process a proof run is draining on. The flag is
        // rechecked under the lock because verify_program_step can set it while
        // this call waits for a run ahead of it.
        let _wp_op_guard = self.main_wp_lock.lock().await;

        // And the EVA transaction, because a re-parse swaps the AST that a
        // concurrent check's alarms are read against. Taken after the WP lock
        // and never before it. This is the only site that holds more than two
        // of the server's locks, so it is where the order documented on
        // FramaCMcpServer comes from; changing the sequence here changes the
        // rule for everything.
        let _eva_op_guard = self.main_eva_lock.lock().await;
        if *self.project_locked.read().await {
            return Err(project_locked_error(
                "reload_project",
                "Project is locked. reload_project is blocked during Phase 2 to prevent annotation loss. \
                 If you are verifying in a sandbox, do NOT call reload_project; use create_sandbox or delete_sandbox instead. \
                 Call verify_program_step with lock_project=false first if this is the final main-project gate.",
            ));
        }

        self.load_project_locked(requested_files, project_options, params.detail, profile_used)
            .await
    }

    /// The load itself, from the marker snapshot to the response.
    ///
    /// Split from reload_project so a caller that already holds main_wp_lock
    /// and then main_eva_lock can load without taking either again: both are
    /// plain mutexes, and the tool method takes them in that order before it
    /// gets here. The caller owns the locks, the project-lock check made under
    /// them, and the profile resolution; everything below acts on the live
    /// instance and assumes nothing else is.
    pub(super) async fn load_project_locked(
        &self,
        requested_files: Option<Vec<String>>,
        project_options: ProjectLoadOptions,
        detail: Option<Detail>,
        profile_used: Option<serde_json::Value>,
    ) -> Result<CallToolResult, McpError> {
        let rte = project_options.rte;
        let previous_markers = {
            let client = self.client.lock().await.clone();
            match client {
                Some(client) => marker_location_snapshot(&client).await.ok(),
                None => None,
            }
        };

        // Read once for both readers below: the file list, when files were not
        // given, and the dropped-flag report, which Frama-C's own import makes
        // necessary either way.
        let database = project_options
            .compilation_database
            .as_deref()
            .map(CompileDatabase::read);
        let files = self
            .files_for_this_load(requested_files, database.as_ref())
            .await?;

        // Before the spawn reads it, so an edit during the analysis that
        // follows cannot change which machine this load is said to have used.
        let machdep_digest = super::checkgaps::machdep_digest(project_options.machdep.as_deref());

        // Spawns, respawns, or reloads in place as the options require.
        self.ensure_main_spawned(files.clone(), project_options.clone())
            .await?;

        // ast_reload_health resets the fetch cursors before fetching. Skipping
        // that leaves fetchFunctions in delta mode, so response.functions comes
        // back empty and the sandbox path has no function cache to resolve
        // against.
        let client = self.require_client().await?;

        // Set on every load, both ways, before any analysis reads them. They
        // decide which alarms EVA emits as well as which guards WP generates,
        // so setting them only where WP generates guards made a second check in
        // one session report unsigned alarms the first one did not. The
        // command-line paths pass the same options, from UNSIGNED_RTE_OPTIONS.
        let unsigned = project_options.unsigned_rte();
        for setter in [
            "kernel.parameters.setWarnUnsignedOverflow",
            "kernel.parameters.setWarnUnsignedDowncast",
        ] {
            client.set(setter, json!(unsigned)).await.map_err(McpError::from)?;
        }
        // Both ways on every load too, for the same reason.
        client
            .set("kernel.parameters.setWarnInvalidPointer", json!(project_options.pointer_rte()))
            .await
            .map_err(McpError::from)?;

        // Read and memoize under one lock. Splitting the two across the
        // ast_reload_health await let a concurrent reload reset the offsets in
        // between, after which storing this call's value put the previous file
        // set's counts back as the answer for the new one. An empty payload if
        // the process is gone, rather than a panic: the state lock was released
        // when ensure_main_spawned returned, so the client and the state are no
        // longer known to agree.
        let parse_diagnostics = {
            let mut state = self.main_frama_c_state.lock().await;
            match state.as_mut() {
                Some(state) => match state.ast_reload_diagnostics.clone() {
                    // Including a cached absence. A process that never got a
                    // boot record cannot grow one, since the boundary it would
                    // need was a property of an instant that has passed, so
                    // ensure_main_spawned poisons it instead and the next
                    // reload answers from a new process.
                    Some(cached) => cached,

                    // A log this server cannot read is not a parse that dropped
                    // nothing, and the difference matters: the record below
                    // carries both soundness categories at zero, which a caller
                    // is entitled to read as "Frama-C kept everything". So the
                    // failure answers with no categories at all, and it is not
                    // cached, since the next call may well read the file.
                    None => match read_parse_window(&state.stdout_log_path, state.ast_parse_log_end)
                    {
                        Ok(log) => {
                            let fresh =
                                ast_parse_diagnostics(&log, state.ast_parse_log_end, &state.working_dir);
                            state.ast_reload_diagnostics = Some(fresh.clone());
                            fresh
                        }
                        Err(error) => unreadable_parse_log(&state.stdout_log_path, &error),
                    },
                },
                None => parse_log_unavailable("the Frama-C process is gone".to_string()),
            }
        };
        let health = ast_reload_health(&client, parse_diagnostics).await?;
        let entries = health.functions;
        {
            let mut state = self.state.write().await;
            state.invalidate_all();
            state.update_functions(&entries);
            state.project_loaded = true;
        }
        let current_markers = marker_location_snapshot(&client).await.ok();
        let stale_markers = match (previous_markers.as_ref(), current_markers.as_ref()) {
            (Some(previous), Some(current)) => {
                retain_markers_in_loaded_files(stale_marker_locations(previous, current), current, &files)
            }
            _ => BTreeMap::new(),
        };
        let stale_marker_count = stale_markers.len();

        // Capped. A reload with RTE on a file that includes <string.h> reports
        // over a thousand of these, nearly all of them inside Frama-C's own
        // libc headers rather than the caller's source, and at roughly 460
        // bytes each they were 551KB of a 569KB response: enough to overflow a
        // tool-result budget before any analysis ran. The count is the signal;
        // the full set stays in session state for whatever needs it.
        //
        // stale_markers is a BTreeMap, so the sample is the first few by marker
        // and the same ones on the next run of the same reload.
        //
        // The sample size depends on detail; see stale_marker_sample_size.
        let stale_marker_sample = stale_marker_sample_size(detail);
        let stale_marker_values = stale_markers
            .values()
            .take(stale_marker_sample)
            .map(|marker| serde_json::to_value(marker).unwrap_or(serde_json::Value::Null))
            .collect::<Vec<_>>();
        let stale_markers_omitted = stale_marker_count.saturating_sub(stale_marker_values.len());
        self.state.write().await.set_stale_markers(stale_markers);

        // Drained last, so the parse and AST-reload diagnostics this load
        // produced are in it. A preprocessing failure or an ACSL type error is
        // otherwise invisible unless some request happens to fail carrying it.
        let (messages, truncated) = drain_messages(&client).await;

        // Summarised unless asked otherwise: see the note on
        // ReloadProjectParams::detail. The shape stays an array of objects
        // carrying "name", which is what callers and tests index by.
        let detail = detail.unwrap_or_default();
        let entries = if detail.is_full() {
            entries
        } else {
            entries
                .iter()
                .map(|entry| {
                    json!({
                        "name": entry.get("name").cloned().unwrap_or(serde_json::Value::Null),
                        "defined": entry.get("defined").cloned().unwrap_or(serde_json::Value::Null),
                    })
                })
                .collect()
        };

        let mut result = json!({
            "functions": entries,
            "detail": detail.as_str(),
            "files": files,
            "rte": rte,
            "include_paths": project_options.include_paths,
            "defines": project_options.defines,
            "force_includes": project_options.force_includes,

            // Echoed like every sibling here, and for a stronger reason than
            // most: these two decide which headers the files were compiled
            // against, so they are part of the load identity a receipt is
            // hashed over. A caller could not otherwise see which program this
            // load actually built.
            "isystem_paths": project_options.isystem_paths,
            "nostdinc": project_options.nostdinc,
            "machdep": project_options.machdep,
            "machdep_digest": machdep_digest,
            "compilation_database": project_options.compilation_database,

            // Null with no database. Read whether or not files were given,
            // because Frama-C takes a database's flags either way.
            "compilation_database_dropped_flags": database
                .as_ref()
                .map(CompileDatabase::dropped_flags),
            "source_location_stability": {
                "checked": previous_markers.is_some() && current_markers.is_some(),
                "stale_marker_count": stale_marker_count,
                "stale_markers": stale_marker_values,
                "stale_markers_omitted": stale_markers_omitted,
            },
            "ast_reload_health": health.payload,
            "messages": messages,
            "messages_truncated": truncated,
        });

        // Named only when one was applied, and reporting what it supplied
        // rather than that it existed: the point is that a later reader can see
        // the model and the reproducing command this load was made under.
        if let Some(used) = profile_used {
            result["verify_profile"] = used;
        }
        {
            let state = self.state.read().await;
            if !state.verification_profiles.is_empty() || !state.recipe_profiles.is_empty() {
                result["verify_profiles_registered"] = json!({
                    "names": state.verification_profiles.keys().collect::<Vec<_>>(),
                    "source": state.verification_profiles_source,
                });

                // Only when there are some, so a registry without recipes
                // reports exactly what it did.
                if !state.recipe_profiles.is_empty() {
                    result["verify_profiles_registered"]["recipe_names"] =
                        json!(state.recipe_profiles.keys().collect::<Vec<_>>());
                }
            }
        }
        Ok(json_result(result))
    }

    /// Declaration of one function. Sandbox instances keep no function cache,
    /// so their marker comes from the sandbox metadata and the payload carries
    /// only name and declaration.
    async fn function_info_payload(&self, function: &str) -> Result<serde_json::Value, McpError> {
        let name = match scope_for_function(function) {
            FunctionScope::Main(name) => name,
            FunctionScope::Sandbox { experiment_id, .. } => {
                let resolved = self.resolve_client(function).await?;
                let decl_marker = {
                    let sandboxes = self.sandboxes.read().await;
                    sandboxes
                        .metadata(experiment_id)
                        .map(|state| state.declaration_marker.clone())
                        .unwrap_or_default()
                };
                if decl_marker.is_empty() {
                    return Err(McpError::from(FramaCError::FunctionNotFound(
                        resolved.function,
                    )));
                }
                let decl_text = resolved
                    .client
                    .get("kernel.ast.printDeclaration", json!(decl_marker))
                    .await
                    .map_err(McpError::from)?;
                return Ok(json!({
                    "name": resolved.function,
                    "declaration": decl_text,
                }));
            }
        };

        let info = self.resolve_function_or_refresh(name).await?;
        let decl_text = (self.require_client().await?)
            .get("kernel.ast.printDeclaration", json!(info.declaration))
            .await
            .map_err(McpError::from)?;
        Ok(json!({
            "name": info.name,
            "marker": info.marker,
            "signature": info.signature,
            "file": info.file,
            "line": info.line,
            "declaration_marker": info.declaration,
            "declaration": decl_text,
        }))
    }

    /// EVA's value range at one program point.
    ///
    /// Was its own get_eva_value tool. It lives here rather than under
    /// get_wp_goals because of the distinction that kept it a tool through an
    /// earlier fold: "investigation" is keyed on a PROPERTY marker, while this
    /// takes the STATEMENT marker a source position resolves to, and
    /// get_wp_goals reads the property table. "context" is where a position
    /// becomes a marker, through "marker_at", so the two halves of that
    /// question are now one tool apart instead of two.
    pub async fn eva_value_payload(
        &self,
        marker: &str,
        callstack: Option<u32>,
    ) -> Result<serde_json::Value, McpError> {
        // callstack is param_opt: pass it when present, and omit the field
        // entirely when absent rather than sending null.
        let mut request_data = json!({"target": marker});
        if let Some(callstack) = callstack {
            request_data["callstack"] = json!(callstack);
        }
        (self.require_client().await?)
            .get("plugins.eva.values.getValues", request_data)
            .await
            .map_err(McpError::from)
    }

    /// What the AST has at one source position.
    ///
    /// `getMarkerAt` returns a single marker or nothing, and which kind of
    /// marker follows the position rather than the caller's intent. Measured on
    /// 33.0: a column inside `return helper(n);` gives a statement `#s4`, the
    /// signature line gives the function's `#v`, and every column of a local
    /// declaration like `int a = n + 1;` gives that variable's `#v`, never the
    /// statement, so "attach an assert to line 42" cannot be promised for a
    /// declaration line. The reply says which kind came back instead of
    /// pretending otherwise, and carries `stmt_id` only when there is one.
    ///
    /// `stmt_id` is the marker's digits: `#s4` is the sid
    /// `inject_all_annotations` takes. Checked against `getFunctionAst` on a
    /// two-function file, whose sids were 1, 2, 4 and 6, 7, 9, so they are
    /// global and not contiguous.
    pub async fn lookup_position_payload(
        &self,
        file: &str,
        line: u32,
        column: u32,
    ) -> Result<serde_json::Value, McpError> {
        let client = self.require_client().await?;
        let marker = client
            .get(
                "kernel.ast.getMarkerAt",
                json!({"file": file, "line": line, "column": column}),
            )
            .await
            .map_err(McpError::from)?;
        let marker = marker.as_str();

        // A path Frama-C does not recognise returns the same nothing as a blank
        // line, and those are opposite answers: one means look elsewhere, the
        // other means there is nothing here. Measured on 33.0, the match is on
        // the path as loaded, so `uncontracted-callee.c` misses where
        // `tests/fixtures/uncontracted-callee.c` and the absolute path both
        // hit. Only worth asking when the lookup found nothing, so `None` here
        // means the question was never put and the path is not in doubt.
        let loaded_files = match marker {
            Some(_) => None,
            None => Some(
                client
                    .get("kernel.ast.getFiles", json!(null))
                    .await
                    .ok()
                    .and_then(|files| files.as_array().cloned())
                    .unwrap_or_default(),
            ),
        };
        let unknown_file = loaded_files
            .as_deref()
            .is_some_and(|loaded| !loaded.iter().any(|path| path.as_str() == Some(file)));

        // Only worth asking once there is a marker, and only ast-utils can
        // answer: the kernel has no request mapping a marker back to its
        // function. `getMarkerAt` registers the marker as a side effect, which
        // is what makes the second request legal at all.
        //
        // A null function is a real answer, not a failure. A global, a type,
        // and a file-scope declaration are all markers with nothing enclosing
        // them, so the field distinguishes "not asked" from "asked, none".
        let mut function = json!(null);
        let mut function_error = json!(null);
        if let Some(marker) = marker {
            match client
                .get("plugins.ast-utils.getMarkerFunction", json!(marker))
                .await
            {
                Ok(reply) => function = reply.get("function").cloned().unwrap_or(json!(null)),

                // Reported rather than swallowed. A plug-in too old to register
                // the request fails here, and folding that into a null function
                // would say "nothing encloses this marker", which is a
                // different and wrong answer.
                Err(e) => function_error = json!(e.to_string()),
            }
        }

        Ok(json!({
            "kind": "position",
            "file": file,
            "line": line,
            "column": column,
            "marker": marker,
            "marker_kind": if unknown_file { "unknown_file" } else { marker_kind(marker) },
            "stmt_id": marker.and_then(marker_stmt_id),
            "function": function,
            "function_error": function_error,
            "loaded_files": if unknown_file { json!(loaded_files) } else { json!(null) },
        }))
    }

    /// Resolve an identifier by name: a function first, then a global
    /// variable.
    ///
    /// A sandbox name like "exp42:foo" is a function by construction, so it
    /// skips the cache lookup that would only ever answer for the main
    /// project.
    pub async fn lookup_symbol_payload(
        &self,
        name: &str,
    ) -> Result<serde_json::Value, McpError> {
        if let FunctionScope::Sandbox { .. } = scope_for_function(name) {
            let mut result = self.function_info_payload(name).await?;
            result["kind"] = json!("function");
            return Ok(result);
        }

        // Try function cache first
        if self.resolve_function_or_refresh(name).await.is_ok() {
            let mut result = self.function_info_payload(name).await?;
            result["kind"] = json!("function");
            return Ok(result);
        }

        // Try global variable cache
        if let Ok(info) = self.resolve_global_or_refresh(name).await {
            return Ok(json!({
                "kind": "global_variable",
                "name": info.name,
                "type": info.typ,
                "file": info.file,
                "line": info.line,
                "marker": info.marker,
                "declaration": info.declaration,
            }));
        }

        Err(McpError::from(FramaCError::SymbolNotFound(name.to_string())))
    }

    async fn list_files_payload(&self) -> Result<serde_json::Value, McpError> {
        (self.require_client().await?)
            .get("kernel.ast.getFiles", json!(null))
            .await
            .map_err(McpError::from)
    }

    async fn list_functions_payload(&self) -> Result<serde_json::Value, McpError> {
        if self.state.read().await.functions.is_empty() {
            let client = self.require_client().await?;
            let entries = reload_fetch(
                &client,
                "kernel.ast.reloadFunctions",
                "kernel.ast.fetchFunctions",
            )
            .await?;
            self.state.write().await.update_functions(&entries);
        }
        let st = self.state.read().await;
        let funcs: Vec<_> = st
            .functions
            .values()
            .map(|f| {
                json!({
                    "name": f.name,
                    "signature": f.signature,
                    "file": f.file,
                    "line": f.line,
                })
            })
            .collect();
        Ok(json!(funcs))
    }

    pub async fn list_globals_payload(&self) -> Result<serde_json::Value, McpError> {
        if self.state.read().await.globals.is_empty() {
            let client = self.require_client().await?;
            let entries = reload_fetch(
                &client,
                "kernel.ast.reloadGlobals",
                "kernel.ast.fetchGlobals",
            )
            .await?;
            self.state.write().await.update_globals(&entries);
        }
        let st = self.state.read().await;
        let globals: Vec<_> = st
            .globals
            .values()
            .map(|g| {
                json!({
                    "name": g.name,
                    "type": g.typ,
                    "file": g.file,
                    "line": g.line,
                })
            })
            .collect();
        Ok(json!(globals))
    }

    /// The functions a proof of this program still needs a contract for.
    ///
    /// Whole-program and answered in one request, because the alternative is
    /// one getContractContext per defined function: a thousand round trips for
    /// a payload of a few hundred rows, which is one action one bounded payload
    /// inverted.
    ///
    /// A list rather than a check gap. A function two hops down with no
    /// contract is not a gap in any caller's proof, since WP used the direct
    /// callee's contract and ASSUMED_CALLEE_CONTRACT already covers the case
    /// where that contract is vacuous. What this answers is what a person still
    /// has to write, which is a work list rather than a verdict.
    async fn list_contract_frontier_payload(&self) -> Result<serde_json::Value, McpError> {
        (self.require_client().await?)
            .get("plugins.ast-utils.getContractFrontier", json!(null))
            .await
            .map_err(|error| {
                // What actually happened first, then the likely cause. A
                // request this plug-in does not register is the common failure
                // and worth naming, but a timeout, a dropped connection and a
                // plug-in error all arrive here too, and reporting those as a
                // version mismatch sends the reader to reinstall something that
                // is already correct.
                McpError::internal_error(
                    format!(
                        "plugins.ast-utils.getContractFrontier failed: {error}. If the request is \
                         unknown, the ast-utils plug-in installed in this switch is older than \
                         this server"
                    ),
                    None,
                )
            })
    }

    /// Declarations as the kernel's declAttributes table reports them: decl,
    /// kind, self, name, label and source per row.
    ///
    /// kernel.ast.getDeclarations is registered by neither 33.0 nor
    /// 34.0~beta, so the table's reload and fetch pair is the request that
    /// answers on both. Markers are passed through as the server wrote them,
    /// including the "code:" prefix 34.0~beta adds.
    async fn list_declarations_payload(&self) -> Result<serde_json::Value, McpError> {
        let client = self.require_client().await?;
        let entries = reload_fetch(
            &client,
            "kernel.ast.reloadDeclAttributes",
            "kernel.ast.fetchDeclAttributes",
        )
        .await?;
        Ok(serde_json::Value::Array(entries))
    }

    #[tool(
        description = "Report which C sources parse under Frama-C and what stops the rest, grouped by cause and ranked by how many files each blocks. \
        This measures the parse surface; it cannot widen it. A header_not_found is either a header of this project missing from include_paths or a system header Frama-C's libc does not model, and a locally written declaration answers the first by not being needed and the second not at all, while an undeclared_name is what a stub header can honestly supply. The report says which cause each file hit."
    )]
    pub async fn parse_surface(
        &self,
        Parameters(params): Parameters<ParseSurfaceParams>,
    ) -> Result<CallToolResult, McpError> {
        let files = params.files.unwrap_or_default();
        if files.is_empty() {
            return Err(McpError::invalid_params(
                "files must name at least one C source. Expand the set in the shell, as in \
                 git ls-files \"src/*.c\", so which files were measured stays visible.",
                None,
            ));
        }
        let options = ProjectLoadOptions {
            include_paths: params.include_paths.unwrap_or_default(),
            defines: params.defines.unwrap_or_default(),
            force_includes: params.force_includes.unwrap_or_default(),
            machdep: params.machdep,
            compilation_database: None,

            // This path measures whether files parse; it never runs WP, so no
            // obligations are generated either way.
            rte: false,

            // These two do change the answer: they decide which headers a file
            // is compiled against, and a survey run without the flags the build
            // passes measures a different program than the build parses.
            isystem_paths: params.isystem_paths.unwrap_or_default(),
            nostdinc: params.nostdinc.unwrap_or(false),
            unsigned_rte_skipped: false,
            pointer_rte_requested: false,
            builtin_models: None,
            inline_calls: Vec::new(),
        };
        validate_project_options(&options)?;
        let args = project_cli_args(&options);

        // One process per file, several at a time. The probes are independent
        // and each is short, but a serial sweep of a real tree is minutes of
        // wall clock for a question asked while waiting on the answer. The
        // server's pool, not this call's. Two concurrent sweeps must not double
        // the number of Frama-C children that exist.
        let permits = self.parse_probe_slots.clone();
        let mut probes = tokio::task::JoinSet::new();
        for (index, file) in files.iter().enumerate() {
            let permits = permits.clone();
            let program = self.frama_c_path.clone();
            let args = args.clone();
            let file = file.clone();
            probes.spawn(async move {
                let _permit = permits.acquire_owned().await;
                let probe = probe_parse(&program, &args, &file).await;
                (index, file, probe)
            });
        }
        let mut results = Vec::with_capacity(files.len());
        while let Some(joined) = probes.join_next().await {
            let outcome = joined.map_err(|e| {
                McpError::internal_error(format!("parse probe did not finish: {e}"), None)
            })?;
            results.push(outcome);
        }

        // Back into the caller's order. The probes finish in whatever order the
        // parses take, and a report whose file list reorders itself run to run
        // cannot be diffed against the last one.
        results.sort_by_key(|(index, _, _)| *index);
        let probed: Vec<(String, ParseProbe)> = results
            .into_iter()
            .map(|(_, file, probe)| (file, probe))
            .collect();

        Ok(json_result(parse_surface_payload(
            &probed,
            matches!(params.detail, Some(Detail::Full)),
        )))
    }

    #[tool(description = "List loaded project entities, sandboxes, or conclusion summaries by kind.")]
    async fn list(
        &self,
        Parameters(params): Parameters<ListParams>,
    ) -> Result<CallToolResult, McpError> {
        if params.status.is_some() && !matches!(params.kind, ListKind::Conclusions) {
            return Err(McpError::invalid_params(
                "status is only supported for kind=\"conclusions\"",
                None,
            ));
        }
        if params.function.is_some() && !matches!(params.kind, ListKind::Conclusions) {
            return Err(McpError::invalid_params(
                "function is only supported for kind=\"conclusions\"",
                None,
            ));
        }
        if params.status.is_some() && params.function.is_some() {
            return Err(McpError::invalid_params(
                "status cannot be combined with function",
                None,
            ));
        }
        let result = match params.kind {
            ListKind::Files => self.list_files_payload().await?,
            ListKind::Functions => self.list_functions_payload().await?,
            ListKind::Globals => self.list_globals_payload().await?,
            ListKind::Declarations => self.list_declarations_payload().await?,
            ListKind::Sandboxes => self.sandbox_list_payload().await?,
            ListKind::Conclusions => self.conclusions_payload(params.status, params.function).await?,
            ListKind::ContractFrontier => self.list_contract_frontier_payload().await?,
        };
        Ok(json_result(result))
    }
}

/// A compilation database read once per load: its path, and its entries or
/// the reason they could not be read. The reason is kept rather than raised
/// because only the file-list reader needs the entries to exist; the
/// dropped-flag report says the database was unreadable, and Frama-C's own
/// import then says what is wrong with it.
pub struct CompileDatabase {
    path: String,
    entries: Result<Vec<serde_json::Value>, String>,
}

impl CompileDatabase {
    pub fn read(path: &str) -> Self {
        let entries = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read compilation database: {e}"))
            .and_then(|text| {
                serde_json::from_str::<serde_json::Value>(&text)
                    .map_err(|e| format!("failed to parse compilation database JSON: {e}"))
            })
            .and_then(|value| match value {
                serde_json::Value::Array(entries) => Ok(entries),
                _ => Err("compilation database must be a JSON array".to_string()),
            });
        CompileDatabase { path: path.to_string(), entries }
    }

    /// The dropped-flag report, or {"unreadable": reason} when the entries
    /// could not be read, so "nothing dropped" and "nothing checked" do not
    /// look alike. compile_flags_dropped_gap reads only the first.
    pub fn dropped_flags(&self) -> serde_json::Value {
        match &self.entries {
            Ok(entries) => compile_database_dropped_flags(entries),
            Err(reason) => json!({"unreadable": reason}),
        }
    }
}

fn compile_database_files(database: &CompileDatabase) -> Result<Vec<String>, McpError> {
    let db_path = std::path::PathBuf::from(&database.path);
    let entries = database
        .entries
        .as_ref()
        .map_err(|e| McpError::invalid_params(e.clone(), None))?;

    let mut files = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in entries {
        let file = entry.get("file").and_then(|v| v.as_str()).ok_or_else(|| {
            McpError::invalid_params("compilation database entry is missing file", None)
        })?;
        let file_path = std::path::PathBuf::from(file);
        let resolved = if file_path.is_absolute() {
            file_path
        } else {
            let directory = entry
                .get("directory")
                .and_then(|v| v.as_str())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    db_path
                        .parent()
                        .map(std::path::Path::to_path_buf)
                        .unwrap_or_else(|| std::path::PathBuf::from("."))
                });
            directory.join(file_path)
        };
        let resolved = resolved.to_string_lossy().into_owned();
        if seen.insert(resolved.clone()) {
            files.push(resolved);
        }
    }

    if files.is_empty() {
        return Err(McpError::invalid_params(
            "compilation database contains no files",
            None,
        ));
    }
    Ok(files)
}

/// Compiler flags that change what the program means and that Frama-C drops
/// when it imports a compilation database, with what each one changes.
///
/// Frama-C keeps only -I, -idirafter, -include, -imacros, -isystem, -D and -U
/// from an entry and drops the rest with a debug-level message, so the build
/// and the analysis can disagree about the program with nothing said. Matched
/// as a whole token or as "flag=value". -std is not here: it is on nearly every
/// entry, and no measurement
/// has shown it changing what Frama-C parses.
pub const DROPPED_SEMANTIC_FLAGS: &[(&str, &str)] = &[
    ("-funsigned-char", "char is unsigned in the build; the machdep decides it here"),
    ("-fsigned-char", "char is signed in the build; the machdep decides it here"),
    ("-fwrapv", "signed overflow wraps in the build; RTE still reports it as undefined"),
    ("-fno-strict-overflow", "signed overflow wraps in the build; RTE still reports it as undefined"),
    ("-m32", "the build targets a 32-bit data model; the machdep decides it here"),
    ("-mx32", "the build targets the x32 data model; the machdep decides it here"),
    ("-m16", "the build targets a 16-bit data model; the machdep decides it here"),
    ("--target", "the build names a target; the machdep decides sizes and alignment here"),
    ("-target", "the build names a target; the machdep decides sizes and alignment here"),
    ("-mabi", "the build selects an ABI; the machdep decides sizes and alignment here"),
    ("-fshort-wchar", "wchar_t is 16 bits in the build; the machdep decides it here"),
    ("-fshort-enums", "enums are packed in the build; the machdep decides it here"),
    ("-fpack-struct", "structs are packed in the build; the machdep decides layout here"),
    ("-funsigned-bitfields", "plain bit-fields are unsigned in the build"),
];

/// The semantic flags a compilation database carries that Frama-C will drop,
/// as an object from flag to how many entries carry it and what it changes.
/// Empty when there are none. A database that cannot be read never reaches
/// this: CompileDatabase::dropped_flags reports it as {"unreadable": reason}.
pub fn compile_database_dropped_flags(entries: &[serde_json::Value]) -> serde_json::Value {
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    for entry in entries {
        // Once per entry, however often an entry repeats a flag.
        let flags: std::collections::BTreeSet<&str> = compile_entry_tokens(entry)
            .iter()
            .filter_map(|token| dropped_semantic_flag(token))
            .collect();
        for flag in flags {
            *counts.entry(flag).or_default() += 1;
        }
    }
    let mut object = serde_json::Map::new();
    for (flag, entries) in counts {
        let effect = DROPPED_SEMANTIC_FLAGS
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, effect)| *effect)
            .unwrap_or_default();
        object.insert(flag.to_string(), json!({"entries": entries, "effect": effect}));
    }
    serde_json::Value::Object(object)
}

/// An entry's argv, from "arguments" when present and otherwise "command"
/// split the way a POSIX shell splits words: single quotes literal, double
/// quotes and backslash escaping one character. A plain whitespace split left
/// "'-fwrapv'" quoted, so the flag went unmatched and its gap unreported.
/// Expansion, substitution and globbing are not shell behaviour this needs.
fn compile_entry_tokens(entry: &serde_json::Value) -> Vec<String> {
    match entry.get("arguments").and_then(|a| a.as_array()) {
        Some(arguments) => arguments.iter().filter_map(|a| a.as_str()).map(str::to_string).collect(),
        None => entry
            .get("command")
            .and_then(|c| c.as_str())
            .map(shell_words)
            .unwrap_or_default(),
    }
}

/// The rest of a double-quoted span, up to its closing quote, with a
/// backslash escaping the character after it.
fn push_double_quoted(chars: &mut std::str::Chars<'_>, word: &mut String) {
    while let Some(c) = chars.next() {
        match c {
            '"' => return,
            '\\' => word.extend(chars.next()),
            c => word.push(c),
        }
    }
}

/// POSIX shell word splitting without expansion. See compile_entry_tokens.
pub fn shell_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => words.extend(word.take()),
            '\'' => {
                let current = word.get_or_insert_with(String::new);
                current.extend(chars.by_ref().take_while(|c| *c != '\''));
            }
            '"' => push_double_quoted(&mut chars, word.get_or_insert_with(String::new)),
            '\\' => word.get_or_insert_with(String::new).extend(chars.next()),
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    words.extend(word);
    words
}

/// The DROPPED_SEMANTIC_FLAGS entry a token is, written alone or as
/// "flag=value".
fn dropped_semantic_flag(token: &str) -> Option<&'static str> {
    DROPPED_SEMANTIC_FLAGS
        .iter()
        .map(|(flag, _)| *flag)
        .find(|flag| token == *flag || token.strip_prefix(flag).is_some_and(|rest| rest.starts_with('=')))
}

/// The characters a preprocessor entry may contain.
///
/// This is the security boundary, not a formatting nicety. All three lists land
/// inside one -cpp-extra-args value, and Frama-C hands that value to a shell
/// (its own -kernel-h marks the option "unsafe in sandbox mode"; there is no
/// argv form). So the entries are shell input, and an allowlist is the only
/// complete defense: a denylist of metacharacters has to enumerate every one,
/// and a whitespace ban alone does not, because "$(cmd)", backticks, and the
/// "${IFS}" space substitution all carry no whitespace. A reload_project call
/// with defines ["X=$(touch${IFS}/tmp/x)"] created the file before this list
/// existed.
///
/// The set covers the legitimate content of all three fields: C identifiers and
/// "=" for defines, path and header characters ("." "/" "+") for the include
/// lists. A define value that needs a shell-active character, a parenthesized
/// expression like "(1<<10)" or a quoted string, is refused rather than
/// escaped; force_include a header that spells it instead.
pub(crate) fn is_cpp_arg_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '=' | '.' | '/' | '+' | '-')
}

/// Reject a preprocessor entry that cannot survive the trip to Frama-C, or that
/// could steer the shell it is handed to.
///
/// One rule for all three lists. A leading dash is refused because the caller
/// wrote the flag instead of its value ("-D_Atomic=" would render as
/// "-D-D_Atomic="); naming the mistake beats reshaping it, since only the
/// caller knows which was meant. Every other rejection is the allowlist above.
///
/// The complaint names the field, so a diagnostic still says which list the bad
/// entry was in.
fn validate_cpp_entries(entries: &[String], complaint: &'static str) -> Result<(), McpError> {
    let unusable = |entry: &String| {
        entry.is_empty() || entry.starts_with('-') || !entry.chars().all(is_cpp_arg_char)
    };
    if entries.iter().any(unusable) {
        return Err(McpError::invalid_params(complaint, None));
    }
    Ok(())
}

/// Parse probes running at once, across the whole server. One Frama-C front
/// end is cheap, a tree's worth in series is not, and a machine's worth at once
/// helps nobody.
pub const PARSE_PROBE_MAX_PARALLEL: usize = 8;

/// What one file did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseProbe {
    Parsed,
    Blocked(ParseBlock),
}

/// Why one file would not parse, named so a caller can act on it.
///
/// Frama-C reports the two causes worth telling apart in different voices, and
/// the honest answer to each is different. The preprocessor refusing a header
/// says only that it was not found, and that reads two ways: a header of this
/// project is missing from the include path, which wants an entry and no stub
/// at all, or Frama-C's libc does not model a system header, which a local
/// header declaring only what the tree calls does not close either, because
/// the analysis then reasons about bodies that do not exist. The kernel
/// refusing a name is a missing declaration, which a stub can supply as the
/// platform declares it. Reporting both as "did not parse" is what leaves a
/// reader unable to tell which one they are looking at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseBlock {
    pub cause: &'static str,
    pub subject: Option<String>,
    pub message: String,
}

/// Read the first thing that stopped a parse out of a Frama-C run's output.
///
/// First rather than worst, because the errors after it are usually its
/// consequences: a tally over all of them counts one cause several times and
/// ranks it above a cause that stopped a whole file on its own.
pub fn classify_parse_failure(output: &str) -> ParseBlock {
    let lines: Vec<_> = output.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        if let Some(header) = crate::error::missing_header_name(line).or_else(|| {
            crate::error::missing_extensionless_name(line).filter(|header| {
                lines[index + 1..]
                    .iter()
                    .take(2)
                    .any(|line| includes_header(line, header))
            })
        }) {
            return ParseBlock {
                cause: "header_not_found",
                subject: Some(header.to_string()),
                message: line.trim().to_string(),
            };
        }
        if let Some(name) = undeclared_name(line) {
            return ParseBlock {
                cause: "undeclared_name",
                subject: Some(name),
                message: line.trim().to_string(),
            };
        }
    }

    // Nothing recognized. The first error line still beats a bare "did not
    // parse", and a shape this does not know is a reason to go and read it
    // rather than a reason to invent a cause for it.
    ParseBlock {
        cause: "other",
        subject: None,

        // Matched case-insensitively. Frama-C writes "User Error:" as often as
        // "user error", and a case-sensitive search left the one branch whose
        // job is to quote what it could not classify returning an empty string.
        message: unclassified_message(output),
    }
}

/// The error line plus the body under it.
///
/// Frama-C puts the location on the line carrying "User Error:" and the reason
/// on the indented lines after it, so quoting one line yields
/// "src/syscall/sys.c:86: User Error:" and names nothing. That is the branch
/// whose whole job is to say what it could not classify, and it was the half
/// that mattered: the line below it read "Cannot find field ru_maxrss in type
/// struct rusage", which identifies the cause outright.
///
/// Bounded, because the echoed source that follows can run long and this is a
/// diagnostic rather than a transcript.
fn unclassified_message(output: &str) -> String {
    const MAX_BODY_LINES: usize = 4;

    let mut lines = output.lines().skip_while(|line| {
        let lower = line.to_ascii_lowercase();
        !(lower.contains("user error") || lower.contains("error:"))
    });
    let Some(head) = lines.next() else {
        return String::new();
    };

    // Continuation is indentation: the next unindented line is a new message,
    // not more of this one.
    let body = lines
        .take_while(|line| line.starts_with(char::is_whitespace) && !line.trim().is_empty())
        .take(MAX_BODY_LINES);

    std::iter::once(head)
        .chain(body)
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether a line is an include directive naming this header.
///
/// C allows whitespace between the hash and the directive, so "# include" and
/// a tab-separated form are both legal and both appear in echoed source. A
/// literal "#include" match misses them and drops the file into "other", which
/// is the bucket that names no cause at all.
fn includes_header(line: &str, header: &str) -> bool {
    // The hash is found rather than anchored at the start: Frama-C echoes the
    // offending source with a line number and a bar in front of it, so the
    // directive is mid-line. Anchoring was the first attempt and it dropped the
    // ordinary case while fixing the spaced one.
    let Some(hash) = line.find('#') else {
        return false;
    };
    line[hash + 1..].trim_start().starts_with("include") && line.contains(header)
}

/// The identifier out of the kernel's "Cannot resolve variable".
fn undeclared_name(line: &str) -> Option<String> {
    let rest = line.split_once("Cannot resolve variable ")?.1;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// One file, one Frama-C front end, nothing after it.
pub async fn probe_parse(program: &str, args: &[String], file: &str) -> ParseProbe {
    // Asked before spawning. A path that is not there is not a parse failure,
    // and reporting it as one is the miscategorisation this report exists to
    // avoid: it would sit in the ranking beside real modeling gaps and send
    // someone looking for a header that was never the problem.
    if !std::path::Path::new(file).is_file() {
        return ParseProbe::Blocked(ParseBlock {
            cause: "missing_file",
            subject: None,
            message: format!("{file} is not a file"),
        });
    }
    let mut command = tokio::process::Command::new(program);

    // A dropped timeout future does not reap the child on its own, so without
    // this every probe that runs long leaves a Frama-C behind.
    command.kill_on_drop(true);
    command.args(args);

    // No plugin is asked for, so this run is the parse and the typecheck and
    // nothing else, which is the whole question being asked.
    command.arg("-no-autoload-plugins");
    command.arg(file);
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let run = tokio::time::timeout(crate::mcp::budgets::PARSE_PROBE_BUDGET, command.output()).await;
    match run {
        Ok(Ok(output)) if output.status.success() => ParseProbe::Parsed,
        Ok(Ok(output)) => {
            // Frama-C writes its diagnostics to stdout, so a probe reading only
            // stderr would classify every failure here as "other".
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push('\n');
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            ParseProbe::Blocked(classify_parse_failure(&text))
        }
        Ok(Err(e)) => ParseProbe::Blocked(ParseBlock {
            cause: "probe_failed",
            subject: None,
            message: format!("could not run {program}: {e}"),
        }),
        Err(_) => ParseProbe::Blocked(ParseBlock {
            cause: "timeout",
            subject: None,
            message: format!(
                "the parse did not finish in {}s",
                crate::mcp::budgets::PARSE_PROBE_BUDGET.as_secs()
            ),
        }),
    }
}

/// The report, assembled from what the probes found.
pub fn parse_surface_payload(probed: &[(String, ParseProbe)], full: bool) -> serde_json::Value {
    let mut causes: std::collections::BTreeMap<(&'static str, String), Vec<&str>> =
        std::collections::BTreeMap::new();
    let mut per_file = Vec::new();
    let mut parsed = 0usize;
    for (file, probe) in probed {
        match probe {
            ParseProbe::Parsed => {
                parsed += 1;
                if full {
                    per_file.push(json!({"file": file, "parses": true}));
                }
            }
            ParseProbe::Blocked(block) => {
                causes
                    .entry((block.cause, block.subject.clone().unwrap_or_default()))
                    .or_default()
                    .push(file);
                if full {
                    per_file.push(json!({
                        "file": file,
                        "parses": false,
                        "cause": block.cause,
                        "subject": block.subject,
                        "message": block.message,
                    }));
                }
            }
        }
    }
    let mut blocked_by: Vec<serde_json::Value> = causes
        .iter()
        .map(|((cause, subject), files)| {
            json!({
                "cause": cause,
                "subject": (!subject.is_empty()).then_some(subject),
                "files": files.len(),
                "example": files.first(),
            })
        })
        .collect();

    // Ranked by how many files each blocks, because closing the largest buys
    // the most and the counts are the point of the report. Ties break on the
    // subject so two runs over one tree produce one answer.
    blocked_by.sort_by(|a, b| {
        b["files"]
            .as_u64()
            .cmp(&a["files"].as_u64())
            .then_with(|| a["subject"].as_str().cmp(&b["subject"].as_str()))
    });

    let mut payload = json!({
        "files_total": probed.len(),
        "files_parsed": parsed,
        "files_blocked": probed.len() - parsed,
        "blocked_by": blocked_by,
        "next_action": parse_surface_next_action(&blocked_by),
    });
    if full {
        payload["files"] = json!(per_file);
    }
    payload
}

/// What to do about the largest group, in the terms that group deserves.
fn parse_surface_next_action(blocked_by: &[serde_json::Value]) -> serde_json::Value {
    let Some(top) = blocked_by.first() else {
        return json!({
            "tool": null,
            "args": {},
            "reason": "Every file parsed under these flags.",
            "blockers": [],
            "confidence": "high",
        });
    };

    let cause = top["cause"].as_str().unwrap_or("other");
    let subject = top["subject"].as_str().unwrap_or("");
    let count = top["files"].as_u64().unwrap_or(0);
    let reason = match cause {
        "header_not_found" => format!(
            "{subject} was not found on the include path and blocks {count} of these files. Two different things look like this. If it belongs to this project, the include path is short an entry and no stub is called for. If it is a system header Frama-C's libc does not model, writing one that declares only what this tree calls does not model it either: the analysis would reason about bodies that do not exist, and a proof resting on that is worth less than no proof. Check which it is before writing anything."
        ),
        "undeclared_name" => format!(
            "{subject} is declared nowhere the analyzer can see and blocks {count} of these files. This is the case a stub answers honestly: declare it as the platform declares it, with the same type."
        ),
        "timeout" => format!(
            "{count} of these files did not finish parsing. That is a front end problem rather than a missing declaration; read one of them directly."
        ),
        "missing_file" => format!(
            "{count} of these paths are not files. Nothing was measured for them, so they are not evidence either way about what parses; check how the list was built."
        ),
        _ => format!(
            "The largest group is {cause}, blocking {count} of these files. Its message is in the per-file list, which detail: \"full\" returns; read it before deciding what it is."
        ),
    };
    json!({
        "tool": null,
        "args": {},
        "reason": reason,
        "blockers": [cause],
        "confidence": "medium",
    })
}

pub fn validate_project_options(options: &ProjectLoadOptions) -> Result<(), McpError> {
    // Exhaustive so a field added later cannot slip past validation unnoticed:
    // the decision "does this one need a grammar" is made here or nowhere.
    //
    // Bound rather than elided, and every binding is used below. Destructuring
    // all eight to "_" and then reading them back through options. was the
    // decorative form: the compiler's only demand on a new field would have
    // been that someone type its name beside the others, which is the same
    // amount of thought as ignoring it.
    let ProjectLoadOptions {
        include_paths,
        defines,
        force_includes,
        isystem_paths,
        machdep,
        compilation_database,

        // Booleans, with no spelling to get wrong.
        rte: _,
        nostdinc: _,
        unsigned_rte_skipped: _,
        pointer_rte_requested: _,
        builtin_models: _,
        inline_calls,
    } = options;

    // Function names that become one comma-joined argument, so a comma or a
    // leading dash would change what the argument means.
    if inline_calls.iter().any(|name| {
        name.is_empty()
            || name.starts_with(|c: char| c.is_ascii_digit())
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    }) {
        return Err(McpError::invalid_params(
            "inline_calls entries must be C function names of [A-Za-z0-9_] \
             not starting with a digit",
            None,
        ));
    }
    validate_cpp_entries(
        include_paths,
        "include_paths entries must be non-empty directories of [A-Za-z0-9_./+-] \
         without a leading dash (write \"include\", not \"-Iinclude\")",
    )?;
    validate_cpp_entries(
        defines,
        "defines entries must be non-empty NAME or NAME=VALUE of [A-Za-z0-9_=./+-] \
         without a leading dash (write \"_Atomic=\", not \"-D_Atomic=\")",
    )?;
    validate_cpp_entries(
        force_includes,
        "force_includes entries must be non-empty header names of [A-Za-z0-9_./+-] \
         without a leading dash (write \"builtins.h\", not \"-include builtins.h\")",
    )?;
    validate_cpp_entries(
        isystem_paths,
        "isystem_paths entries must be non-empty directories of [A-Za-z0-9_./+-] \
         without a leading dash (write \"include\", not \"-isystem include\")",
    )?;

    // compilation_database gets only the dash rule, because it is a path the
    // caller chose and a real one can hold a character the preprocessor
    // allowlist was never written for. Refusing those would be this validator
    // inventing a restriction rather than closing one.
    //
    // Frama-C decides whether a non-name machdep argument is YAML from its
    // contents, so do not infer that from a filename suffix.
    if let Some(machdep) = machdep.as_deref() {
        if machdep.is_empty() || machdep.starts_with('-') {
            return Err(McpError::invalid_params(
                "machdep must be a non-empty predefined name or YAML machdep file path without a \
                 leading dash (write \"gcc_x86_64\" or \"machdeps/custom\", not \"-machdep gcc_x86_64\")",
                None,
            ));
        }
    }
    if let Some(compilation_database) = compilation_database.as_deref() {
        if compilation_database.is_empty() || compilation_database.starts_with('-') {
            return Err(McpError::invalid_params(
                "compilation_database must be a non-empty path without a leading dash \
                 (write \"build/compile_commands.json\", not \"-json-compilation-database build\")",
                None,
            ));
        }
    }
    Ok(())
}
