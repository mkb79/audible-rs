//! Shared command context (D10): eager config, lazy client via
//! `tokio::sync::OnceCell`. `&Ctx` is `Sync` and shareable as `Arc<Ctx>`.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use secrecy::SecretString;
use tokio::sync::OnceCell;

use crate::api::client::Client;
use crate::auth::AuthError;
use crate::auth::Authenticator;
use crate::auth::authfile::AuthFileError;
use crate::auth::legacy::LegacyError;
use crate::output::{self, Output, OutputFormat};

use super::resolve::SettingsView;
use super::schema::{Account, Config, PasswordSource};
use super::{passwords, paths, resolve};

/// A `prompt`-source account whose passphrase cannot be asked for
/// headlessly (audit 2026-07-17, E5). Typed — not a bare message — so the
/// `/v1` router can recognize it in an anyhow chain and answer 423
/// (Locked) instead of a generic 500 (audit 2026-07-18, A7).
#[derive(Debug)]
pub struct AccountLocked {
    /// The locked account's name.
    pub account: String,
}

impl std::fmt::Display for AccountLocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "account {:?} is locked (password_source = prompt) — unlock it with \
             `audible account unlock -a {}`",
            self.account, self.account
        )
    }
}

impl std::error::Error for AccountLocked {}

/// The three global selectors (`-a/-s/-m`), as passed from the CLI.
#[derive(Debug, Clone, Default)]
pub struct Selectors {
    /// `-a/--account`.
    pub account: Option<String>,
    /// `-s/--settings`.
    pub settings: Option<String>,
    /// `-m/--marketplace`.
    pub marketplace: Option<String>,
}

/// Context handed to every command.
pub struct Ctx {
    config: Config,
    config_dir: PathBuf,
    selectors: Selectors,
    output: OutputFormat,
    client: OnceCell<Client>,
    /// The account's library DB, opened once per process (one connection
    /// thread); handles are cheap clones sharing it.
    db: OnceCell<crate::db::Db>,
    /// Warning-class messages recorded for the `-o json` envelope
    /// (AUD-279); [`Ctx::warn`] mirrors each to stderr as it is raised.
    warnings: std::sync::Mutex<Vec<output::Warning>>,
    /// Whether stdout already carried this run's payload/envelope — the
    /// error path emits its envelope only when nothing was printed yet
    /// (at most one envelope per run).
    printed: std::sync::atomic::AtomicBool,
    /// Under `-o json`, a payload printed before the run's outcome was known
    /// ([`Ctx::print_pending`]); the dispatch boundary puts it into the
    /// run's one envelope, next to the error if the run failed.
    pending: std::sync::Mutex<Option<serde_json::Value>>,
    /// The envelopes this context emitted, so tests can read them back.
    #[cfg(test)]
    emitted: std::sync::Mutex<Vec<String>>,
    /// The previews [`Ctx::print_preview`] showed on stderr, for tests.
    #[cfg(test)]
    previewed: std::sync::Mutex<Vec<String>>,
}

impl Ctx {
    /// Creates the context from the platform config location.
    pub fn new(selectors: Selectors) -> Result<Self> {
        Self::with_dir(paths::config_dir(), selectors)
    }

    /// Creates the context from an explicit config directory (tests).
    pub fn with_dir(config_dir: PathBuf, selectors: Selectors) -> Result<Self> {
        let config_file = config_dir.join(paths::CONFIG_FILE_NAME);
        let config = Config::load(&config_file)
            .with_context(|| format!("could not load {}", config_file.display()))?;
        Ok(Self::with_config(config_dir, config, selectors))
    }

    /// Creates the context from an **already-loaded** config — the
    /// agent's mtime-cached one (audit 2026-07-17, E4: the daemon
    /// re-read and re-parsed `config.toml` on every `/v1` request and
    /// gained no freshness by it). The config must come from
    /// [`Config::load`], which validated it.
    pub fn with_config(config_dir: PathBuf, config: Config, selectors: Selectors) -> Self {
        Self {
            config,
            config_dir,
            selectors,
            output: OutputFormat::default(),
            client: OnceCell::new(),
            db: OnceCell::new(),
            warnings: std::sync::Mutex::new(Vec::new()),
            printed: std::sync::atomic::AtomicBool::new(false),
            pending: std::sync::Mutex::new(None),
            #[cfg(test)]
            emitted: std::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            previewed: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Sets the rendering format (global `--output` flag).
    pub fn with_output(mut self, format: OutputFormat) -> Self {
        self.output = format;
        self
    }

    /// The selected rendering format.
    pub fn output_format(&self) -> OutputFormat {
        self.output
    }

    /// Renders structured command output to stdout. Drains the recorded
    /// warnings into the `-o json` envelope (AUD-279); the other formats
    /// already carried them on stderr.
    pub fn print(&self, output: &Output) {
        self.printed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // This payload owns the run's envelope; a held one is superseded.
        self.pending.lock().expect("pending mutex").take();
        if self.output == OutputFormat::Json {
            self.emit_envelope(None, output::result_value(output));
            return;
        }
        let warnings = std::mem::take(&mut *self.warnings.lock().expect("warnings mutex"));
        output::print(output, self.output, &warnings);
    }

    /// Raises a warning-class message (AUD-279): something was degraded or
    /// silently narrowed — a skipped title class, stale data. Mirrors the
    /// message to stderr immediately and records it for the `-o json`
    /// envelope. **The** API for such messages — commands must not
    /// `eprintln!` them ad hoc. `code` is the stable machine contract
    /// (snake_case, never reworded once shipped); not for explanations of
    /// a normal empty result, which stay plain stderr hints (AUD-205).
    pub fn warn(&self, code: &'static str, message: impl Into<String>) {
        let message = message.into();
        // Best effort: a warning raised after a held payload must not panic
        // the run away on a broken stderr (see `print_pending`).
        output::note!("{message}");
        self.warnings
            .lock()
            .expect("warnings mutex")
            .push(output::Warning { code, message });
    }

    /// Emits the failure envelope (`error` set; `result` is the payload held
    /// by [`Ctx::print_pending`], or `null`) for a run that fails before
    /// printing its payload — called once from the dispatch boundary. A
    /// no-op outside `-o json` or when stdout already carries this run's
    /// envelope (at most one per run; the error still reaches stderr and
    /// the exit code either way).
    pub fn emit_error_envelope(&self, message: &str) {
        if self.output != OutputFormat::Json {
            return;
        }
        if self
            .printed
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let result = self.take_pending();
        self.emit_envelope(Some(message), result);
    }

    /// Emits the success envelope for a run that finished without printing
    /// its payload — `result` is the held payload ([`Ctx::print_pending`]),
    /// or `null` for a mutation that has none — called once from
    /// the dispatch boundary, so **every** command answers `-o json` with
    /// exactly one envelope. A no-op outside `-o json`, after a payload,
    /// or after [`Ctx::mark_raw_stdout`].
    pub fn emit_success_envelope(&self) {
        if self.output != OutputFormat::Json {
            return;
        }
        if self
            .printed
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let result = self.take_pending();
        self.emit_envelope(None, result);
    }

    /// The codes of the warnings recorded so far, for tests.
    #[cfg(test)]
    pub(crate) fn warning_codes(&self) -> Vec<&'static str> {
        let warnings = self.warnings.lock().expect("warnings mutex");
        warnings.iter().map(|warning| warning.code).collect()
    }

    /// The payload held by [`Ctx::print_pending`], or `null`.
    fn take_pending(&self) -> serde_json::Value {
        self.pending
            .lock()
            .expect("pending mutex")
            .take()
            .unwrap_or(serde_json::Value::Null)
    }

    /// Writes the run's one envelope, with the warnings recorded so far.
    fn emit_envelope(&self, error: Option<&str>, result: serde_json::Value) {
        let warnings = std::mem::take(&mut *self.warnings.lock().expect("warnings mutex"));
        let rendered = output::envelope(error, &warnings, result);
        println!("{rendered}");
        #[cfg(test)]
        self.emitted.lock().expect("emitted mutex").push(rendered);
    }

    /// Declares that this run's stdout is a raw artifact outside the
    /// `-o json` contract (a shell-completion script, CSV, a wire dump) —
    /// the dispatch boundary then emits no envelope around it. Each call
    /// site is a documented passthrough exception in `output/mod.rs`.
    pub fn mark_raw_stdout(&self) {
        self.printed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// `api`'s documented failure-with-body (AUD-279): the server answered
    /// a non-2xx whose body is the valuable part — the envelope carries
    /// `error` **and** the body under `result`. Each caller pairs it with
    /// a returned error, so the exit code stays honest; the printed-flag
    /// keeps the dispatch boundary from emitting a second envelope.
    pub fn print_json_error_with_result(&self, message: &str, result: serde_json::Value) {
        if self.output != OutputFormat::Json {
            return;
        }
        if self
            .printed
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        self.emit_envelope(Some(message), result);
    }

    /// Prints a payload the run may still fail after: a preview shown
    /// before a confirmation, a summary followed by an aggregate error, the
    /// results of a batch in which some items failed. The human formats
    /// print it at once. Under `-o json` it is held, and the dispatch
    /// boundary emits it in the run's one envelope, with `error` set if the
    /// run fails — never as a payload envelope that reads `error: null`
    /// while the run exits nonzero. A later [`Ctx::print`] replaces it.
    /// Write the stderr lines that follow with `output::note!`: an
    /// `eprintln!` that panics on a broken stderr would end the run before
    /// the boundary and lose the held payload.
    pub fn print_pending(&self, output: &Output) {
        if self.output == OutputFormat::Json {
            *self.pending.lock().expect("pending mutex") = Some(output::result_value(output));
        } else {
            self.print(output);
        }
    }

    /// A preview of what a confirmed run will change — the records or files
    /// it is about to remove — handled like [`Ctx::print_pending`]. Under
    /// `-o json` it is also shown as a table on stderr when a person will be
    /// asked to confirm (`ask`, from `prompt::will_ask`), so they see what
    /// they confirm before stdout carries it in the envelope. If that write
    /// fails, the run fails before anyone is asked — nobody confirms a list
    /// they could not see — and the envelope still carries the preview.
    pub fn print_preview(&self, output: &Output, ask: bool) -> Result<()> {
        self.print_pending(output);
        if ask && self.output == OutputFormat::Json {
            let table = output::render(output, OutputFormat::Table, &[]);
            if !table.is_empty() {
                use std::io::Write as _;
                writeln!(std::io::stderr(), "{table}")
                    .context("could not show the preview to confirm")?;
                #[cfg(test)]
                self.previewed.lock().expect("previewed mutex").push(table);
            }
        }
        Ok(())
    }

    /// Ends a run whose payload and failure were decided together — a batch
    /// in which some items failed, a probe whose answer is a denial: prints
    /// the payload through [`Ctx::print_pending`] and returns the failure,
    /// so the exit code stays honest and `-o json` carries both.
    pub fn print_outcome(
        &self,
        output: Option<&Output>,
        failure: Option<anyhow::Error>,
    ) -> Result<()> {
        if let Some(output) = output {
            self.print_pending(output);
        }
        failure.map_or(Ok(()), Err)
    }

    /// The loaded (validated) config.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Directory holding `config.toml` and the auth files.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Full path of `config.toml`.
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(paths::CONFIG_FILE_NAME)
    }

    /// Resolves the account name to operate on:
    /// `-a/--account` → `AUDIBLE_ACCOUNT` → `default_account` → the sole
    /// account.
    pub fn account_name(&self) -> Result<String> {
        let env = std::env::var("AUDIBLE_ACCOUNT").ok();
        let name = resolve::account_name(
            self.selectors.account.as_deref(),
            env.as_deref(),
            &self.config,
        )?;
        Ok(name.to_owned())
    }

    /// The resolved account.
    pub fn account(&self) -> Result<&Account> {
        let name = self.account_name()?;
        Ok(resolve::account(&self.config, &name)?)
    }

    /// The settings fallback view (selected bundle → `settings.default`):
    /// `-s/--settings` → `AUDIBLE_SETTINGS` → `account.default_settings`
    /// → `"default"`.
    pub fn settings_view(&self) -> Result<SettingsView<'_>> {
        let name = self.settings_name()?;
        Ok(SettingsView::resolve(&self.config, &name)?)
    }

    /// The resolved settings bundle name (`-s/--settings` → `AUDIBLE_SETTINGS`
    /// → `account.default_settings` → `"default"`). Used to write settings to
    /// the right `[settings.<name>]` (e.g. `download reorganize`).
    pub fn settings_name(&self) -> Result<String> {
        let account = self.account()?;
        let env = std::env::var("AUDIBLE_SETTINGS").ok();
        Ok(
            resolve::settings_name(self.selectors.settings.as_deref(), env.as_deref(), account)
                .to_owned(),
        )
    }

    /// The resolved marketplace set (`-m/--marketplace` → `AUDIBLE_MARKETPLACE`
    /// → the account's `default_marketplaces`; `all` → its `marketplaces`).
    pub fn marketplaces(&self) -> Result<Vec<String>> {
        let account = self.account()?;
        let env = std::env::var("AUDIBLE_MARKETPLACE").ok();
        Ok(resolve::marketplaces(
            self.selectors.marketplace.as_deref(),
            env.as_deref(),
            account,
        )?)
    }

    /// The raw `-m/--marketplace` selector (or `AUDIBLE_MARKETPLACE`), before
    /// any account-based resolution. Used by `account login`, which registers a
    /// brand-new account and so has no marketplace axis to resolve against yet.
    pub fn marketplace_selector(&self) -> Option<String> {
        self.selectors
            .marketplace
            .clone()
            .or_else(|| std::env::var("AUDIBLE_MARKETPLACE").ok())
    }

    /// The single marketplace for single-host commands (`api`, direct
    /// `download`). Errors when the set is not exactly one.
    pub fn marketplace_single(&self) -> Result<String> {
        let mut set = self.marketplaces()?;
        match set.len() {
            1 => Ok(set.pop().expect("len checked")),
            n => bail!(
                "this command works on a single marketplace, but -m/--marketplace \
                 selected {n} ({}); narrow it with -m <cc>",
                set.join(",")
            ),
        }
    }

    /// Whether the client cell is already initialized (the session is
    /// unlocked). Used by the agent's `unlock` (AUD-116).
    pub fn is_unlocked(&self) -> bool {
        self.client.initialized()
    }

    /// Unlocks this context's client with an **explicit** passphrase and
    /// caches it, for the agent's `account unlock` (AUD-116) — bypasses
    /// `password_source`/prompt so `prompt` accounts can be opened
    /// headless. Errors if already unlocked or the passphrase is wrong;
    /// the passphrase is dropped (zeroized) at the end of the call.
    pub async fn unlock_with_password(&self, password: SecretString) -> Result<()> {
        if self.client.initialized() {
            bail!("account is already unlocked");
        }
        let account_name = self.account_name()?;
        let account = resolve::account(&self.config, &account_name)?;
        let auth_path = self.auth_path(account);
        let auth = Authenticator::load_file(&auth_path, Some(password))
            .await
            .context("could not unlock the account with this passphrase")?;
        let client = Client::builder(auth).build()?;
        // Another task may have unlocked concurrently; that is fine.
        let _ = self.client.set(client);
        Ok(())
    }

    /// Resolves an account's auth-file path: an absolute `auth_file` as-is,
    /// else relative to the config dir. One rule (audit 2026-07-18, D2) —
    /// the loaders and the `account remove`/`logout` teardown must resolve
    /// the **identical** file, or logout could delete a different file than
    /// the loader opens.
    pub fn auth_path(&self, account: &Account) -> PathBuf {
        if account.auth_file.is_absolute() {
            account.auth_file.clone()
        } else {
            self.config_dir.join(&account.auth_file)
        }
    }

    /// The API client for the selected account, built once per process.
    /// The client carries no marketplace default (it uses the account's
    /// registration locale); marketplace-specific requests set their own
    /// `country_code`.
    pub async fn client(&self) -> Result<&Client> {
        self.client
            .get_or_try_init(|| async {
                let auth = self.authenticator().await?;
                Ok(Client::builder(auth).build()?)
            })
            .await
    }

    /// Loads the auth material of the selected account, honoring its
    /// `password_source`.
    pub async fn authenticator(&self) -> Result<Authenticator> {
        let account_name = self.account_name()?;
        let account = resolve::account(&self.config, &account_name)?;

        let auth_path = self.auth_path(account);

        let password = resolve_password(&self.config_dir, &account_name, account).await?;
        let prompt_allowed = account.password_source == PasswordSource::Prompt;

        match Authenticator::load_file(&auth_path, password).await {
            Ok(auth) => Ok(auth),
            Err(error) if prompt_allowed && password_required(&error) => {
                let term = console::Term::stderr();
                // Headless callers (the agent's session map) cannot answer
                // a prompt — fail with the actionable state instead of a
                // cryptic read error (audit 2026-07-17, E5). Typed so the
                // `/v1` router can answer 423 instead of a 500.
                if !term.is_term() {
                    return Err(AccountLocked {
                        account: account_name,
                    }
                    .into());
                }
                term.write_str(&format!("Password for account {account_name:?}: "))?;
                let password = SecretString::from(term.read_secure_line()?);
                Authenticator::load_file(&auth_path, Some(password))
                    .await
                    .context("could not open the auth file with this password")
            }
            Err(error) => Err(anyhow::Error::new(error)
                .context(format!("could not load {}", auth_path.display()))),
        }
    }

    /// Resolved `[db]` settings: the selected settings bundle's `db`
    /// override wins over the global `[db]` section.
    pub(crate) fn db_config(&self) -> Result<super::schema::DbConfig> {
        let view = self.settings_view()?;
        Ok(view
            .db_override()
            .cloned()
            .unwrap_or_else(|| self.config.db.clone()))
    }

    /// Path of the selected account's library database
    /// (`account_{sha256(user_id)[..16]}.sqlite` under `db.dir`),
    /// resolved without opening the file — for `db backup`/`restore`.
    /// One file per account; the marketplace is a column inside the DB.
    pub(crate) async fn library_db_path(&self) -> Result<PathBuf> {
        let client = self.client().await?;
        let user_id = client.customer_id().context(
            "auth data carries no customer_info.user_id — re-import the account \
             from a freshly used Python auth file",
        )?;
        let dir = self
            .db_config()?
            .dir
            .clone()
            .unwrap_or_else(|| paths::data_dir().join("db"));
        Ok(dir.join(crate::db::account_file_name(user_id)))
    }

    /// Opens (and migrates) the selected account's library database —
    /// once per process; later calls get a cheap clone of the cached
    /// handle (same connection thread). `db reset`/`restore` never open
    /// the DB (they use [`Self::library_db_path`]), so the cache cannot
    /// hold a handle to a replaced file.
    pub(crate) async fn open_library_db(&self) -> Result<crate::db::Db> {
        let db = self
            .db
            .get_or_try_init(|| async {
                let path = self.library_db_path().await?;
                let busy_timeout_ms = self.db_config()?.busy_timeout_ms;
                anyhow::Ok(crate::db::Db::open(path, busy_timeout_ms).await?)
            })
            .await?;
        Ok(db.clone())
    }
}

/// `AUDIBLE_AUTH_PASSWORD_<NAME>` (name uppercased, `-` → `_`), falling
/// back to `AUDIBLE_AUTH_PASSWORD`.
fn env_password(account_name: &str) -> Result<SecretString> {
    let specific = format!(
        "AUDIBLE_AUTH_PASSWORD_{}",
        account_name.to_ascii_uppercase().replace('-', "_")
    );
    for var in [specific.as_str(), "AUDIBLE_AUTH_PASSWORD"] {
        if let Ok(value) = std::env::var(var) {
            return Ok(SecretString::from(value));
        }
    }
    bail!("password_source = \"env\": neither {specific} nor AUDIBLE_AUTH_PASSWORD is set")
}

/// Resolves the non-interactive auth-file passphrase for an account per its
/// `password_source`. `Ok(None)` for `prompt` — the caller prompts on
/// demand. A `file` account without an entry in the passwords file is an
/// error: there is nothing to open the auth file with.
pub(crate) async fn resolve_password(
    config_dir: &Path,
    account_name: &str,
    account: &Account,
) -> Result<Option<SecretString>> {
    let stored = stored_password(config_dir, account_name, account).await?;
    if stored.is_none() && account.password_source == PasswordSource::File {
        bail!(
            "no passwords entry for account {account_name:?} in {} — add it with \
             `audible account password source file -a {account_name}`",
            passwords::resolve_path(config_dir, account).display()
        );
    }
    Ok(stored)
}

/// The passphrase the account's source has on record. `Ok(None)` for
/// `prompt`, and for a `file` account without an entry in the passwords
/// file: [`resolve_password`] makes that an error, while `account password
/// source file` — the command that writes the entry — reads it as "nothing
/// stored yet". Blocking work (command/file IO) runs off the async executor.
pub(crate) async fn stored_password(
    config_dir: &Path,
    account_name: &str,
    account: &Account,
) -> Result<Option<SecretString>> {
    match account.password_source {
        PasswordSource::Prompt => Ok(None),
        PasswordSource::Env => Ok(Some(env_password(account_name)?)),
        PasswordSource::Command => {
            let command = account.password_command.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "account {account_name:?}: password_source = \"command\" but \
                     password_command is unset"
                )
            })?;
            Ok(Some(run_password_command(&command).await?))
        }
        PasswordSource::File => {
            let path = passwords::resolve_path(config_dir, account);
            let account_owned = account_name.to_owned();
            let found =
                tokio::task::spawn_blocking(move || passwords::lookup(&path, &account_owned))
                    .await
                    .expect("blocking passwords lookup must not panic")?;
            Ok(found)
        }
    }
}

/// How long a `password_command` may take when nobody is at a terminal.
///
/// The bound applies only where no terminal is attached — cron, a systemd
/// unit. A command that never returns there (`op read` while signed out, a
/// keychain prompt with no GUI session to draw it) would block the run
/// forever, with no output and nobody to cancel it.
///
/// At a terminal the command may take as long as it needs. It may be asking
/// the user for something — a passphrase on `/dev/tty`, a Touch ID tap — and
/// giving up on it mid-prompt leaves it behind on the terminal, still reading
/// what the user types. A real hang ends with Ctrl-C there.
const PASSWORD_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Runs `command` through the shell and returns its stdout as the passphrase
/// (one trailing newline stripped). Never surfaces stdout in errors.
///
/// Without a terminal on stdin or stderr the command gets
/// [`PASSWORD_COMMAND_TIMEOUT`]; see there for why only then.
pub(crate) async fn run_password_command(command: &str) -> Result<SecretString> {
    use std::io::IsTerminal as _;
    let at_a_terminal = std::io::stdin().is_terminal() || std::io::stderr().is_terminal();
    let bound = (!at_a_terminal).then_some(PASSWORD_COMMAND_TIMEOUT);
    run_password_command_within(command, bound).await
}

/// [`run_password_command`] with the bound spelled out (`None`: wait as long
/// as the command takes), so both paths are testable without a terminal and
/// without waiting [`PASSWORD_COMMAND_TIMEOUT`] out.
async fn run_password_command_within(
    command: &str,
    bound: Option<std::time::Duration>,
) -> Result<SecretString> {
    let mut cmd = shell(command);
    // No stdin, as it has always been: the command must not take what is
    // piped into `audible` itself (`api --body -`). `kill_on_drop` ends the
    // shell when the wait is given up. That is why the wait is a
    // `tokio::process` future and not a blocking task: a blocking task cannot
    // be dropped, so a timeout around one would leak its thread as well.
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = cmd.spawn().context("could not run password_command")?;
    #[cfg(windows)]
    let pid = child.id();
    let wait = child.wait_with_output();
    tokio::pin!(wait);

    let output = match bound {
        Some(bound) => match tokio::time::timeout(bound, &mut wait).await {
            Ok(output) => output,
            Err(_) => {
                // The shell is still alive here, so its tree can be found.
                // On Unix a command the shell started may outlive the shell,
                // but it does not block the run.
                #[cfg(windows)]
                end_process_tree(pid).await;
                bail!(
                    "password_command did not produce a passphrase within {}s; gave up \
                     waiting — unlock the secret store first, or make the command \
                     non-interactive",
                    bound.as_secs()
                )
            }
        },
        None => wait.await,
    }
    .context("could not run password_command")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        if stderr.is_empty() {
            bail!("password_command failed ({})", output.status);
        }
        bail!("password_command failed ({}): {stderr}", output.status);
    }

    let mut pass =
        String::from_utf8(output.stdout).context("password_command output is not UTF-8")?;
    if pass.ends_with('\n') {
        pass.pop();
        if pass.ends_with('\r') {
            pass.pop();
        }
    }
    Ok(SecretString::from(pass))
}

/// Whether `name` is an environment variable this crate uses to carry a secret
/// — an account password, the new password for a rotation, or the plugin
/// broker token — so an external helper must not inherit it. Matched
/// case-insensitively, because Windows environment names are and the `env`
/// password source builds its per-account variant from an uppercased name; the
/// `_` delimiter keeps unrelated names (e.g. `AUDIBLE_AUTH_PASSWORDLESS`) out.
fn is_inherited_credential(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name == "AUDIBLE_AUTH_PASSWORD"
        || name.starts_with("AUDIBLE_AUTH_PASSWORD_")
        || name == "AUDIBLE_NEW_AUTH_PASSWORD"
        || name == "AUDIBLE_BROKER_TOKEN"
}

/// Strips the crate's own secret environment variables from a child command, so
/// an external helper never inherits them. Everything else the child would
/// inherit (PATH, HOME, proxy settings, and whatever its own command sets) is
/// left in place, so a conformant helper keeps working. (Third-party secrets a
/// user's setup may export — a vault session, say — are not enumerable here;
/// `std::env::vars_os` also copies each value, which this drops at once.)
fn deny_inherited_credentials(cmd: &mut tokio::process::Command) {
    for (name, _) in std::env::vars_os() {
        if is_inherited_credential(&name.to_string_lossy()) {
            cmd.env_remove(&name);
        }
    }
}

/// The shell call that runs `command`.
#[cfg(not(windows))]
pub(crate) fn shell(command: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg(command);
    cmd
}

/// The shell call that runs `command`.
///
/// `cmd` does not take its command the way other programs take an argument:
/// it reads the rest of its command line as it stands. `arg` escapes every
/// double quote of `command` as `\"`, an escape `cmd` does not know and
/// passes on, so the called program got the quotes as part of its arguments
/// (AUD-338). The command is appended unescaped instead, inside one pair of
/// quotes of its own. With `/S`, `cmd` removes exactly that pair — the first
/// and the last quote of the line — and runs what is in between as written.
#[cfg(windows)]
pub(crate) fn shell(command: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("cmd");
    cmd.arg("/S").arg("/C").raw_arg(format!("\"{command}\""));
    cmd
}

/// The shell call that runs an **external DRM helper** `command`: like
/// [`shell`], but with the crate's own secret environment variables stripped so
/// the helper (which may be third-party) never inherits them. Only a helper
/// launch uses this; the password-source `shell` keeps the full environment it
/// may need to produce the password.
pub(crate) fn helper_shell(command: &str) -> tokio::process::Command {
    let mut cmd = shell(command);
    deny_inherited_credentials(&mut cmd);
    cmd
}

#[cfg(test)]
mod envelope_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn new_ctx(format: OutputFormat) -> (tempfile::TempDir, Ctx) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "version = 1\n").unwrap();
        let ctx = Ctx::with_dir(dir.path().to_path_buf(), Default::default())
            .unwrap()
            .with_output(format);
        (dir, ctx)
    }

    /// The envelopes the context emitted, parsed.
    fn emitted(ctx: &Ctx) -> Vec<serde_json::Value> {
        ctx.emitted
            .lock()
            .unwrap()
            .iter()
            .map(|text| serde_json::from_str(text).unwrap())
            .collect()
    }

    fn table() -> Output {
        Output::table(vec!["asin"], vec![vec!["B0".to_owned()]])
    }

    /// Under `-o json` a pending payload waits for the run's outcome: a
    /// failure puts it next to the error in the one envelope, with the
    /// warnings raised meanwhile, and nothing follows it.
    #[test]
    fn a_pending_payload_shares_the_failure_envelope() {
        let (_dir, ctx) = new_ctx(OutputFormat::Json);
        ctx.print_pending(&table());
        assert!(!ctx.printed.load(Ordering::Relaxed), "held, not printed");
        ctx.warn("spatial_downgraded", "B0: requesting stereo instead");
        ctx.emit_error_envelope("1 of 2 item(s) failed");
        ctx.emit_error_envelope("a second error");
        ctx.emit_success_envelope();

        let envelopes = emitted(&ctx);
        assert_eq!(envelopes.len(), 1, "one envelope per run");
        assert_eq!(envelopes[0]["error"]["message"], "1 of 2 item(s) failed");
        assert_eq!(envelopes[0]["result"][0]["asin"], "B0");
        assert_eq!(envelopes[0]["warnings"][0]["code"], "spatial_downgraded");
    }

    /// A run that succeeds emits its pending payload as the result, with no
    /// error; a run with none still answers with `result: null`.
    #[test]
    fn a_pending_payload_is_the_success_result() {
        let (_dir, ctx) = new_ctx(OutputFormat::Json);
        ctx.print_pending(&table());
        ctx.emit_success_envelope();
        let envelopes = emitted(&ctx);
        assert!(envelopes[0]["error"].is_null());
        assert_eq!(envelopes[0]["result"][0]["asin"], "B0");

        let (_dir, ctx) = new_ctx(OutputFormat::Json);
        ctx.emit_error_envelope("failed");
        assert!(emitted(&ctx)[0]["result"].is_null());
    }

    /// The human formats print a pending payload at once; the boundary then
    /// emits nothing more. A later `print` replaces a held payload.
    #[test]
    fn a_pending_payload_prints_at_once_for_people() {
        let (_dir, ctx) = new_ctx(OutputFormat::Table);
        ctx.print_pending(&table());
        assert!(ctx.printed.load(Ordering::Relaxed));
        ctx.emit_error_envelope("failed");
        assert!(emitted(&ctx).is_empty());

        let (_dir, ctx) = new_ctx(OutputFormat::Json);
        ctx.print_pending(&table());
        ctx.print(&Output::KeyValue(vec![("done".into(), "yes".into())]));
        ctx.emit_error_envelope("failed");
        let envelopes = emitted(&ctx);
        assert_eq!(
            envelopes.len(),
            1,
            "the printed payload owns the one envelope"
        );
        assert!(envelopes[0]["error"].is_null());
        assert_eq!(envelopes[0]["result"]["done"], "yes");
    }

    /// A preview is held like any pending payload and reaches the envelope
    /// with the outcome. Under `-o json` it is shown on stderr only when a
    /// person will be asked; the human formats show it on stdout instead.
    #[test]
    fn a_preview_is_held_for_the_outcome_and_shown_to_whoever_confirms() {
        for ask in [true, false] {
            let (_dir, ctx) = new_ctx(OutputFormat::Json);
            ctx.print_preview(&table(), ask).unwrap();
            assert!(!ctx.printed.load(Ordering::Relaxed));
            let shown = ctx.previewed.lock().unwrap().clone();
            if ask {
                assert_eq!(shown.len(), 1);
                assert!(shown[0].contains("B0"), "{shown:?}");
            } else {
                assert!(shown.is_empty(), "nobody is asked: {shown:?}");
            }
            ctx.emit_error_envelope("aborted");
            let envelopes = emitted(&ctx);
            assert_eq!(envelopes.len(), 1);
            assert_eq!(envelopes[0]["error"]["message"], "aborted");
            assert_eq!(envelopes[0]["result"][0]["asin"], "B0");
        }

        let (_dir, ctx) = new_ctx(OutputFormat::Table);
        ctx.print_preview(&table(), true).unwrap();
        assert!(ctx.printed.load(Ordering::Relaxed), "on stdout");
        assert!(ctx.previewed.lock().unwrap().is_empty(), "not twice");
    }

    /// A run's outcome hands its payload to the boundary and returns its
    /// failure, so the one envelope carries both — or just the error, or
    /// just the payload.
    #[test]
    fn an_outcome_reaches_the_envelope_with_its_failure() {
        let failed = || Some(anyhow::anyhow!("1 of 2 item(s) failed"));
        // What the dispatch boundary does with the run's result.
        let settle = |ctx: &Ctx, result: Result<()>| match result {
            Ok(()) => ctx.emit_success_envelope(),
            Err(error) => ctx.emit_error_envelope(&format!("{error:#}")),
        };

        let (_dir, ctx) = new_ctx(OutputFormat::Json);
        settle(&ctx, ctx.print_outcome(Some(&table()), failed()));
        let envelope = &emitted(&ctx)[0];
        assert_eq!(envelope["error"]["message"], "1 of 2 item(s) failed");
        assert_eq!(envelope["result"][0]["asin"], "B0");

        let (_dir, ctx) = new_ctx(OutputFormat::Json);
        settle(&ctx, ctx.print_outcome(None, failed()));
        let envelope = &emitted(&ctx)[0];
        assert_eq!(envelope["error"]["message"], "1 of 2 item(s) failed");
        assert!(envelope["result"].is_null());

        let (_dir, ctx) = new_ctx(OutputFormat::Json);
        settle(&ctx, ctx.print_outcome(Some(&table()), None));
        let envelope = &emitted(&ctx)[0];
        assert!(envelope["error"].is_null());
        assert_eq!(envelope["result"][0]["asin"], "B0");
    }
}

#[cfg(test)]
mod shell_tests {
    use super::is_inherited_credential;

    #[test]
    fn credential_env_policy_covers_the_crate_secrets_case_insensitively() {
        // The account password family (exact and per-account), the rotation
        // password, and the broker token are stripped.
        assert!(is_inherited_credential("AUDIBLE_AUTH_PASSWORD"));
        assert!(is_inherited_credential(
            "AUDIBLE_AUTH_PASSWORD_MARCEL_ANDROID"
        ));
        assert!(is_inherited_credential("AUDIBLE_NEW_AUTH_PASSWORD"));
        assert!(is_inherited_credential("AUDIBLE_BROKER_TOKEN"));
        // Case-insensitive (Windows preserves case but matches without it).
        assert!(is_inherited_credential("Audible_Auth_Password_Book_Club"));
        // The `_` delimiter keeps unrelated names out.
        assert!(!is_inherited_credential("AUDIBLE_AUTH_PASSWORDLESS"));
        assert!(!is_inherited_credential("PATH"));
        assert!(!is_inherited_credential("HOME"));
        assert!(!is_inherited_credential("AUDIBLE_CONFIG_DIR"));
    }
}

/// Ends the shell and everything it started.
///
/// On Windows killing the shell alone does not end the wait. The program the
/// shell started keeps running and keeps the output pipes open. Those pipes
/// are read on blocking threads, and a runtime waits for such threads when it
/// shuts down — so the run would end only when the program does, which is the
/// hang the bound is there to end (AUD-340). With the whole tree gone the
/// pipes close. Best effort: if `taskkill` cannot be run, the wait is as long
/// as it was.
#[cfg(windows)]
pub(crate) async fn end_process_tree(pid: Option<u32>) {
    let Some(pid) = pid else { return };
    let _ = tokio::process::Command::new("taskkill")
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await;
}

fn password_required(error: &AuthError) -> bool {
    matches!(
        error,
        AuthError::File(AuthFileError::PasswordRequired)
            | AuthError::Legacy(LegacyError::PasswordRequired)
    )
}

#[cfg(test)]
mod password_tests {
    use super::*;
    use crate::config::schema::{Account, PasswordSource};
    use secrecy::ExposeSecret as _;

    fn account(source: PasswordSource) -> Account {
        Account {
            auth_file: "alice.auth".into(),
            password_source: source,
            password_command: None,
            password_file: None,
            marketplaces: vec!["de".into()],
            default_marketplaces: vec!["de".into()],
            default_settings: None,
            widevine_cdm: None,
            fairplay_helper: None,
            widevine_helper: None,
        }
    }

    #[tokio::test]
    async fn prompt_resolves_to_none() {
        let acc = account(PasswordSource::Prompt);
        let got = resolve_password(Path::new("/nonexistent"), "alice", &acc)
            .await
            .unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn command_runs_the_shell_and_strips_one_newline() {
        let mut acc = account(PasswordSource::Command);
        acc.password_command = Some("echo hunter2".to_owned());
        let got = resolve_password(Path::new("/nonexistent"), "alice", &acc)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.expose_secret(), "hunter2");
    }

    /// `cmd` gets the command as it is written: its own `echo` prints the
    /// quotes it was given and nothing else (AUD-338).
    #[cfg(windows)]
    #[tokio::test]
    async fn command_reaches_cmd_with_its_double_quotes_as_written() {
        let got = run_password_command(r#"echo "a b""#).await.unwrap();
        assert_eq!(got.expose_secret(), r#""a b""#);
    }

    /// The shape of a real command on Windows: a quoted program path with a
    /// space in it and a quoted argument. The program gets the argument
    /// without the quotes (AUD-338).
    #[cfg(windows)]
    #[tokio::test]
    async fn quoted_program_path_and_quoted_argument_reach_the_program() {
        let dir = tempfile::tempdir().unwrap();
        let tool_dir = dir.path().join("with space");
        std::fs::create_dir(&tool_dir).unwrap();
        let tool = tool_dir.join("tool.cmd");
        // `%~1` is the first argument with its surrounding quotes removed.
        std::fs::write(&tool, "@echo %~1\r\n").unwrap();
        let command = format!(r#""{}" "a b""#, tool.display());
        let got = run_password_command(&command).await.unwrap();
        assert_eq!(got.expose_secret(), "a b");
    }

    #[tokio::test]
    async fn command_failure_is_an_error_without_leaking_stdout() {
        let mut acc = account(PasswordSource::Command);
        // The command prints to stdout, then exits non-zero. The shell differs
        // by platform (sh -c vs cmd /C), so the command syntax does too — this
        // way the failure path is really exercised on each, not just Unix.
        #[cfg(unix)]
        let command = "echo secret-should-not-appear; exit 3";
        #[cfg(windows)]
        let command = "echo secret-should-not-appear& exit 3";
        acc.password_command = Some(command.to_owned());
        let err = resolve_password(Path::new("/nonexistent"), "alice", &acc)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("password_command failed"), "{err}");
        assert!(
            !err.contains("secret-should-not-appear"),
            "stdout leaked: {err}"
        );
    }

    /// The clock runs until the runtime is gone: on Windows a command that
    /// was left running kept the runtime from shutting down, so the run did
    /// not end before the command did (AUD-340).
    #[test]
    fn command_that_hangs_is_given_up_on_and_reported() {
        // A command that never exits on its own; the bound is short so the
        // test is fast, but it is the same code path as the 60s default.
        // `exec` turns the shell into `sleep`, so giving up kills it and the
        // test leaves no process behind.
        #[cfg(unix)]
        let command = "exec sleep 60";
        // `timeout` refuses to run without a console to read from, which CI
        // runners don't have; `ping` blocks for the same duration without
        // needing one.
        #[cfg(windows)]
        let command = "ping -n 61 127.0.0.1 > NUL";
        let bound = std::time::Duration::from_millis(250);
        let started = std::time::Instant::now();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = runtime
            .block_on(run_password_command_within(command, Some(bound)))
            .unwrap_err()
            .to_string();
        drop(runtime);
        let took = started.elapsed();
        assert!(err.contains("did not produce a passphrase"), "{err}");
        assert!(err.contains("gave up waiting"), "{err}");
        assert!(
            took < std::time::Duration::from_secs(20),
            "giving up took {took:?}"
        );
    }

    #[tokio::test]
    async fn a_command_well_inside_the_bound_still_succeeds() {
        let bound = std::time::Duration::from_secs(30);
        let got = run_password_command_within("echo hunter2", Some(bound))
            .await
            .unwrap();
        assert_eq!(got.expose_secret(), "hunter2");
    }

    #[tokio::test]
    async fn a_command_without_a_bound_runs_the_same() {
        let got = run_password_command_within("echo hunter2", None)
            .await
            .unwrap();
        assert_eq!(got.expose_secret(), "hunter2");
    }

    #[tokio::test]
    async fn file_looks_up_the_account_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = passwords::default_path(dir.path());
        passwords::upsert(&path, "alice", &SecretString::from("filepass")).unwrap();
        let acc = account(PasswordSource::File);
        let got = resolve_password(dir.path(), "alice", &acc)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.expose_secret(), "filepass");
    }

    #[tokio::test]
    async fn file_missing_entry_points_at_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let acc = account(PasswordSource::File);
        let err = resolve_password(dir.path(), "alice", &acc)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no passwords entry"), "{err}");
        // The hint has to be a command that parses: the mode is the only
        // positional argument, the account comes from `-a`.
        assert!(
            err.contains("`audible account password source file -a alice`"),
            "{err}"
        );
    }

    /// `account password source file` writes the entry, so it must be able
    /// to ask for what is stored without failing on the entry it is about
    /// to write.
    #[tokio::test]
    async fn stored_password_reads_a_missing_file_entry_as_nothing_stored() {
        let dir = tempfile::tempdir().unwrap();
        let acc = account(PasswordSource::File);
        let stored = stored_password(dir.path(), "alice", &acc).await.unwrap();
        assert!(stored.is_none());

        let path = passwords::default_path(dir.path());
        passwords::upsert(&path, "alice", &SecretString::from("filepass")).unwrap();
        let stored = stored_password(dir.path(), "alice", &acc)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.expose_secret(), "filepass");
    }
}
