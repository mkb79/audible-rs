//! Shared terminal prompts (stderr): free-text with default, numbered
//! choice menus, y/N confirmation and secret input. Kept UI-only — no
//! command logic — so every command prompts consistently.

use anyhow::{Context as _, Result, bail};

use crate::output::OutputFormat;

/// Prompts on stderr with a prefilled default (empty input keeps it).
pub(crate) fn prompt_with_default(label: &str, default: &str) -> Result<String> {
    let term = console::Term::stderr();
    term.write_str(&format!("{label} [{default}]: "))?;
    let input = term.read_line()?;
    let trimmed = input.trim();
    Ok(if trimmed.is_empty() {
        default.to_owned()
    } else {
        trimmed.to_owned()
    })
}

/// Prompts until the input matches one of the allowed choices.
/// Presents `choices` as a numbered menu and returns the chosen value. The user
/// may enter the number or the literal value; an empty line keeps `default`.
/// Deliberately a plain numbered list (no TTY-only widget) so `setup` still
/// works when stdin is piped.
pub(crate) fn prompt_choice(label: &str, choices: &[&str], default: &str) -> Result<String> {
    let default_pos = choices.iter().position(|choice| *choice == default);
    loop {
        eprintln!("{label}:");
        for (index, choice) in choices.iter().enumerate() {
            let marker = if Some(index) == default_pos {
                "  (default)"
            } else {
                ""
            };
            eprintln!("  {}) {choice}{marker}", index + 1);
        }
        let picked = prompt_with_default("Select (number or value)", default)?;
        if let Some(choice) = picked
            .parse::<usize>()
            .ok()
            .and_then(|number| number.checked_sub(1))
            .and_then(|index| choices.get(index))
        {
            return Ok((*choice).to_owned());
        }
        if choices.contains(&picked.as_str()) {
            return Ok(picked);
        }
        eprintln!(
            "please pick a number 1-{} or one of: {}",
            choices.len(),
            choices.join(", ")
        );
        // The re-ask reprints the whole menu, so separate it from the failed
        // attempt the same way the caller separates one question from the next.
        eprintln!();
    }
}

/// Where a launched editor writes its stdout. Under `-o json` stdout carries
/// only the envelope (AUD-358), so the editor gets our stderr instead —
/// normally the same terminal, where a terminal editor still draws. The
/// human formats keep the inherited stdout.
pub(crate) fn editor_stdout(format: OutputFormat) -> std::process::Stdio {
    if format == OutputFormat::Json {
        std::io::stderr().into()
    } else {
        std::process::Stdio::inherit()
    }
}

/// Edits `initial` in `$VISUAL`, else `$EDITOR`, else `vi` (`notepad.exe`
/// on Windows), and returns the text, or `None` when the editor left the
/// file as it was. It replaces `dialoguer::Editor` — the same choice of
/// editor, the same splitting of its command line, a `.txt` temp file,
/// trailing newlines trimmed — so that the editor's stdout can be routed
/// ([`editor_stdout`]). Where dialoguer panicked (an editor variable that is
/// empty or not UTF-8) or reported a bare I/O error (an editor that does
/// not start), this fails with a message that names the editor.
pub(crate) fn edit_text(initial: &str, format: OutputFormat) -> Result<Option<String>> {
    let editor = std::env::var_os("VISUAL")
        .or_else(|| std::env::var_os("EDITOR"))
        .unwrap_or_else(|| if cfg!(windows) { "notepad.exe" } else { "vi" }.into());
    // Never run an altered command: a lossy conversion could change it.
    let Some(editor) = editor.to_str() else {
        bail!("the editor in $VISUAL/$EDITOR is not valid UTF-8: {editor:?}");
    };
    edit_text_with(editor, initial, format)
}

/// [`edit_text`] with an explicit editor command line (tests).
fn edit_text_with(editor: &str, initial: &str, format: OutputFormat) -> Result<Option<String>> {
    use std::io::Write as _;

    let mut file = tempfile::Builder::new()
        .prefix("edit-")
        .suffix(".txt")
        .rand_bytes(12)
        .tempfile()?;
    file.write_all(initial.as_bytes())?;
    file.flush()?;
    let written = std::fs::metadata(file.path())?.modified()?;

    let (program, args) = match shell_words::split(editor) {
        Ok(mut parts) if !parts.is_empty() => {
            let program = parts.remove(0);
            (program, parts)
        }
        _ => (editor.to_owned(), Vec::new()),
    };
    let status = std::process::Command::new(&program)
        .args(&args)
        .arg(file.path())
        .stdout(editor_stdout(format))
        .status()
        .with_context(|| format!("could not launch editor {program:?}"))?;

    let mut text = std::fs::read_to_string(file.path())?;
    // Not saved: the file kept its time and its content. (The content check
    // also catches a scripted editor that writes within the clock's tick.)
    let modified = std::fs::metadata(file.path())?.modified()?;
    if status.success() && written >= modified && text == initial {
        return Ok(None);
    }
    let kept = text.trim_end_matches(['\n', '\r']).len();
    text.truncate(kept);
    Ok(Some(text))
}

/// Whether [`confirm`] will put its question to a person: no `--yes`, and
/// stderr is a terminal.
pub(crate) fn will_ask(yes: bool) -> bool {
    !yes && console::Term::stderr().is_term()
}

/// Asks a `y/N` confirmation for a destructive action (prompt on stderr).
/// `yes` — the command's `--yes` flag — skips the question. Fails on a
/// non-interactive stderr so nothing destructive runs without consent.
pub(crate) fn confirm(yes: bool, question: &str) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !will_ask(yes) {
        bail!("this needs confirmation; re-run with --yes in a non-interactive shell");
    }
    let term = console::Term::stderr();
    term.write_str(&format!("{question} [y/N]: "))?;
    let answer = term.read_line()?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Prompts (stderr) for a secret line without echo (e.g. the Amazon password).
pub(crate) fn prompt_secret(label: &str) -> Result<String> {
    let term = console::Term::stderr();
    term.write_str(&format!("{label}: "))?;
    let secret = term.read_secure_line()?;
    if secret.is_empty() {
        bail!("{label} must not be empty");
    }
    Ok(secret)
}

/// Prompts on stderr and requires a non-empty line (used for the redirect URL).
pub(crate) fn prompt_required(label: &str) -> Result<String> {
    let term = console::Term::stderr();
    loop {
        term.write_str(&format!("{label}: "))?;
        let line = term.read_line()?;
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
}

/// The shared many-candidates `--title` picker (audit 2026-07-17, C4 —
/// the library and catalog resolvers carried drifted copies). On a TTY:
/// a multi-select over `labels` (space toggles, `a` all, enter confirms)
/// that reports a one-line "selected N of M" summary instead of
/// dialoguer's echo; returns the chosen indices (empty = nothing
/// selected, already reported). Off a TTY: an error listing at most 20
/// candidates plus `hint` — a single podcast show can expand to hundreds
/// of rows, so the dump is always capped.
///
/// `prompt_label`/`noun` word the two surfaces ("Matches"/"titles",
/// "Catalog matches"/"catalog titles").
pub(crate) fn pick_many(
    prompt_label: &str,
    noun: &str,
    query: &str,
    labels: &[String],
    hint: &str,
) -> Result<Vec<usize>> {
    if !console::Term::stderr().is_term() {
        const MAX_LISTED: usize = 20;
        let mut listing: Vec<String> = labels
            .iter()
            .take(MAX_LISTED)
            .map(|label| format!("  {label}"))
            .collect();
        if labels.len() > MAX_LISTED {
            listing.push(format!("  … and {} more", labels.len() - MAX_LISTED));
        }
        bail!(
            "{} {noun} match {query:?}{hint}:\n{}",
            labels.len(),
            listing.join("\n"),
        );
    }
    // `report(false)`: the default echoes the whole chosen list back as
    // one long line — we clear the picker and print a concise summary.
    let selection = dialoguer::MultiSelect::with_theme(&dialoguer::theme::ColorfulTheme::default())
        .with_prompt(format!(
            "{prompt_label} for {query:?} — space toggles · a all · enter confirms"
        ))
        .items(labels)
        .report(false)
        .interact_on(&console::Term::stderr())?;
    if selection.is_empty() {
        eprintln!("no titles selected for {query:?}");
    } else {
        eprintln!(
            "selected {} of {} for {query:?}",
            selection.len(),
            labels.len()
        );
    }
    Ok(selection)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A saved edit comes back with its trailing newline trimmed; the editor
    /// command line is split like a shell's, as `dialoguer::Editor` did.
    /// The editor puts the file's time back, so only the changed content
    /// tells the edit apart — as when it writes within the clock's tick.
    #[test]
    fn a_saved_edit_returns_the_text() {
        let editor = r#"sh -c 'touch -r "$0" "$0.time" && printf "edited\n" > "$0" && touch -r "$0.time" "$0" && rm "$0.time"'"#;
        let edited = edit_text_with(editor, "", OutputFormat::Table).unwrap();
        assert_eq!(edited.as_deref(), Some("edited"));
    }

    /// Under `-o json` what the editor prints goes to stderr, never to
    /// stdout (AUD-358). Stdout is the process's, so the test runs itself
    /// again as a child and reads both streams.
    #[test]
    fn json_keeps_the_editor_off_stdout() {
        const CHILD: &str = "AUDIBLE_TEST_EDIT_TEXT_CHILD";
        if std::env::var_os(CHILD).is_some() {
            edit_text_with("echo editor-marker", "", OutputFormat::Json).unwrap();
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "commands::prompt::tests::json_keeps_the_editor_off_stdout",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(
            stdout.contains("1 passed"),
            "the child ran the test: {stdout}"
        );
        assert!(!stdout.contains("editor-marker"), "{stdout}");
        assert!(stderr.contains("editor-marker"), "{stderr}");
    }

    /// An editor that leaves the file as it was is no edit.
    #[test]
    fn an_untouched_file_is_no_edit() {
        let edited = edit_text_with("true", "start", OutputFormat::Json).unwrap();
        assert_eq!(edited, None);
    }

    #[test]
    fn an_editor_that_cannot_start_is_an_error() {
        let error = edit_text_with("/nonexistent/editor", "", OutputFormat::Table).unwrap_err();
        assert!(
            format!("{error:#}").contains("could not launch editor"),
            "{error:#}"
        );
    }
}
