//! A command-line parser for our binaries, built rather than derived:
//! nested subcommands, `--long value` and `--long=value` options, short
//! options (`-r value`, `-rvalue`, clustered flags `-vv`), flags, counted
//! flags, repeated and comma-delimited values, positional arguments,
//! required arguments, defaults and environment variables (used when the
//! option is absent, before the default), `-h`/`--help`, `help <command>`
//! and `--version`. `--` ends the options.
//!
//! Values are kept as strings and parsed (`FromStr`) when read. A value
//! that does not parse is a usage error then, as an unknown option or a
//! missing value is while parsing: the message and the usage go to stderr,
//! exit status 2. Help goes to stdout, exit status 0.
//!
//! Not supported: options of a command after its subcommand (global
//! options), optional values, abbreviations, argument groups and
//! conflicts, wrapping of long help texts. A command with subcommands
//! requires one; a value starting with `-` must be given as `--opt=-v`.

use std::fmt::{self, Display, Write};
use std::str::FromStr;

/// A command: its options and arguments, or its subcommands.
#[derive(Clone, Debug)]
pub struct Command {
    name: &'static str,
    about: &'static str,
    version: Option<&'static str>,
    args: Vec<Arg>,
    subcommands: Vec<Command>,
}

/// An option, flag or positional argument. Its id is its long name
/// (`secret-file` for `--secret-file`), the key to read it by.
#[derive(Clone, Debug)]
pub struct Arg {
    id: &'static str,
    kind: Kind,
    short: Option<char>,
    help: &'static str,
    required: bool,
    multiple: bool,
    delimiter: Option<char>,
    default: Option<&'static str>,
    env: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Option,
    Flag,
    Count,
    Positional,
}

impl Arg {
    fn new(id: &'static str, kind: Kind) -> Self {
        Self {
            id,
            kind,
            short: None,
            help: "",
            required: false,
            multiple: false,
            delimiter: None,
            default: None,
            env: None,
        }
    }

    /// `--id <VALUE>`.
    pub fn option(id: &'static str) -> Self {
        Self::new(id, Kind::Option)
    }

    /// `--id`, present or not.
    pub fn flag(id: &'static str) -> Self {
        Self::new(id, Kind::Flag)
    }

    /// `--id`, counted (`-v -v`, `-vv`).
    pub fn count(id: &'static str) -> Self {
        Self::new(id, Kind::Count)
    }

    /// A positional argument, in the order declared.
    pub fn positional(id: &'static str) -> Self {
        Self::new(id, Kind::Positional)
    }

    pub fn short(mut self, short: char) -> Self {
        self.short = Some(short);
        self
    }

    pub fn help(mut self, help: &'static str) -> Self {
        self.help = help;
        self
    }

    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// The option may be repeated; every value is kept.
    pub fn multiple(mut self) -> Self {
        self.multiple = true;
        self
    }

    /// Values are lists split at `delimiter` (`--models a,b`); repeatable.
    pub fn delimiter(mut self, delimiter: char) -> Self {
        self.delimiter = Some(delimiter);
        self.multiple = true;
        self
    }

    pub fn default(mut self, value: &'static str) -> Self {
        self.default = Some(value);
        self
    }

    /// The variable giving the value when the option is absent (an empty
    /// one does not count).
    pub fn env(mut self, name: &'static str) -> Self {
        self.env = Some(name);
        self
    }

    fn takes_value(&self) -> bool {
        matches!(self.kind, Kind::Option | Kind::Positional)
    }

    fn value_name(&self) -> String {
        self.id.to_uppercase().replace('-', "_")
    }

    /// As errors name it: `--pid <PID>`, `<ID>`.
    fn spec(&self) -> String {
        match self.kind {
            Kind::Option => format!("--{} <{}>", self.id, self.value_name()),
            Kind::Flag | Kind::Count => format!("--{}", self.id),
            Kind::Positional => format!("<{}>", self.value_name()),
        }
    }

    /// As help lists it: `-r, --rules <RULES>`, `    --no-reload`.
    fn help_spec(&self) -> String {
        if self.kind == Kind::Positional {
            return self.spec();
        }
        let short = self.short.map_or("    ".into(), |c| format!("-{c}, "));
        let more = if self.kind == Kind::Count { "..." } else { "" };
        format!("{short}{}{more}", self.spec())
    }

    fn help_text(&self) -> String {
        let mut text = self.help.to_string();
        if let Some(env) = self.env {
            let _ = write!(text, " [env: {env}]");
        }
        if let Some(default) = self.default {
            let _ = write!(text, " [default: {default}]");
        }
        text.trim_start().to_string()
    }
}

impl Command {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            about: "",
            version: None,
            args: Vec::new(),
            subcommands: Vec::new(),
        }
    }

    pub fn about(mut self, about: &'static str) -> Self {
        self.about = about;
        self
    }

    /// Adds `-V`/`--version`, printing the name and this.
    pub fn version(mut self, version: &'static str) -> Self {
        self.version = Some(version);
        self
    }

    pub fn arg(mut self, arg: Arg) -> Self {
        self.args.push(arg);
        self
    }

    /// A subcommand; a command with subcommands requires one.
    pub fn subcommand(mut self, command: Command) -> Self {
        self.subcommands.push(command);
        self
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The process's arguments; on a usage error or help, print and exit.
    pub fn parse(&self) -> Matches {
        let args: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|a| {
                a.into_string()
                    .unwrap_or_else(|a| self.fail(&format!("invalid UTF-8 in {a:?}")).exit())
            })
            .collect();
        self.parse_args(self.name, &args, &|name| std::env::var(name).ok())
            .unwrap_or_else(|e| e.exit())
    }

    /// `args` without the program name.
    pub fn try_parse_from<I, S>(&self, args: I) -> Result<Matches, Error>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let args: Vec<String> = args.into_iter().map(Into::into).collect();
        self.parse_args(self.name, &args, &|name| std::env::var(name).ok())
    }

    fn fail(&self, message: &str) -> Error {
        Error::usage(message, &self.usage(self.name))
    }

    fn parse_args(
        &self,
        path: &str,
        args: &[String],
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Matches, Error> {
        let usage = self.usage(path);
        let fail = |message: String| Error::usage(&message, &usage);
        let mut entries: Vec<Entry> = self
            .args
            .iter()
            .map(|arg| Entry {
                arg: arg.clone(),
                values: Vec::new(),
                count: 0,
            })
            .collect();
        let mut positionals =
            (0..self.args.len()).filter(|&i| self.args[i].kind == Kind::Positional);
        let mut subcommand = None;
        let mut options_ended = false;
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            i += 1;
            if options_ended || arg == "-" || !arg.starts_with('-') {
                if !self.subcommands.is_empty() {
                    let sub = self.find_subcommand(arg, &usage)?;
                    if arg == "help" && sub.is_none() {
                        return Err(self.help_for(path, &args[i..], &usage));
                    }
                    let sub = sub.expect("found");
                    let matches = sub.parse_args(&format!("{path} {arg}"), &args[i..], env)?;
                    subcommand = Some((sub.name, Box::new(matches)));
                    break;
                }
                let Some(at) = positionals.next() else {
                    return Err(fail(format!("unexpected argument '{arg}' found")));
                };
                entries[at].record(arg.clone()).map_err(fail)?;
                continue;
            }
            if arg == "--" {
                options_ended = true;
                continue;
            }
            if arg == "-h" || arg == "--help" {
                return Err(Error::help(self.help(path)));
            }
            if let Some(version) = self.version
                && (arg == "-V" || arg == "--version")
            {
                return Err(Error {
                    kind: ErrorKind::Version,
                    text: format!("{} {version}\n", self.name),
                });
            }
            if let Some(long) = arg.strip_prefix("--") {
                let (name, inline) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_string())),
                    None => (long, None),
                };
                let entry = entries
                    .iter_mut()
                    .find(|e| e.arg.kind != Kind::Positional && e.arg.id == name)
                    .ok_or_else(|| fail(format!("unexpected argument '--{name}' found")))?;
                if entry.arg.takes_value() {
                    let value = match inline {
                        Some(value) => value,
                        None => next_value(args, &mut i, &entry.arg).map_err(fail)?,
                    };
                    entry.record(value).map_err(fail)?;
                } else if let Some(value) = inline {
                    return Err(fail(format!(
                        "unexpected value '{value}' for '{}' found; no more were expected",
                        entry.arg.spec()
                    )));
                } else {
                    entry.record_flag().map_err(fail)?;
                }
                continue;
            }
            let shorts = &arg[1..];
            for (at, c) in shorts.char_indices() {
                let entry = entries
                    .iter_mut()
                    .find(|e| e.arg.short == Some(c))
                    .ok_or_else(|| fail(format!("unexpected argument '-{c}' found")))?;
                if !entry.arg.takes_value() {
                    entry.record_flag().map_err(fail)?;
                    continue;
                }
                let rest = &shorts[at + c.len_utf8()..];
                let value = if rest.is_empty() {
                    next_value(args, &mut i, &entry.arg).map_err(fail)?
                } else {
                    rest.strip_prefix('=').unwrap_or(rest).to_string()
                };
                entry.record(value).map_err(fail)?;
                break;
            }
        }

        let mut missing = String::new();
        for entry in &mut entries {
            if entry.count == 0 && entry.arg.takes_value() {
                let from_env = entry.arg.env.and_then(env).filter(|v| !v.is_empty());
                if let Some(value) = from_env.or(entry.arg.default.map(String::from)) {
                    entry.push(value);
                }
            }
            if entry.arg.required && entry.values.is_empty() {
                let _ = write!(missing, "\n  {}", entry.arg.spec());
            }
        }
        if !missing.is_empty() {
            return Err(fail(format!(
                "the following required arguments were not provided:{missing}"
            )));
        }
        if !self.subcommands.is_empty() && subcommand.is_none() {
            if args.is_empty() {
                return Err(Error {
                    kind: ErrorKind::Usage,
                    text: self.help(path),
                });
            }
            let names: Vec<&str> = self.subcommands.iter().map(|c| c.name).collect();
            return Err(fail(format!(
                "'{path}' requires a subcommand but one was not provided\n  [subcommands: {}, help]",
                names.join(", ")
            )));
        }
        Ok(Matches {
            usage,
            entries,
            subcommand,
        })
    }

    /// The subcommand named `name`; `None` for `help` (unless one is called
    /// that).
    fn find_subcommand(&self, name: &str, usage: &str) -> Result<Option<&Command>, Error> {
        match self.subcommands.iter().find(|c| c.name == name) {
            Some(sub) => Ok(Some(sub)),
            None if name == "help" => Ok(None),
            None => Err(Error::usage(
                &format!("unrecognized subcommand '{name}'"),
                usage,
            )),
        }
    }

    /// `help [COMMAND]...`.
    fn help_for(&self, path: &str, names: &[String], usage: &str) -> Error {
        let (mut command, mut path) = (self, path.to_string());
        for name in names {
            match command.subcommands.iter().find(|c| c.name == name) {
                Some(sub) => command = sub,
                None => return Error::usage(&format!("unrecognized subcommand '{name}'"), usage),
            }
            path = format!("{path} {name}");
        }
        Error::help(command.help(&path))
    }

    fn usage(&self, path: &str) -> String {
        let mut usage = path.to_string();
        if self
            .args
            .iter()
            .any(|a| a.kind != Kind::Positional && !a.required)
        {
            usage.push_str(" [OPTIONS]");
        }
        for arg in self
            .args
            .iter()
            .filter(|a| a.required && a.kind != Kind::Positional)
        {
            let _ = write!(usage, " {}", arg.spec());
        }
        for arg in self.args.iter().filter(|a| a.kind == Kind::Positional) {
            let name = arg.value_name();
            let more = if arg.multiple { "..." } else { "" };
            if arg.required {
                let _ = write!(usage, " <{name}>{more}");
            } else {
                let _ = write!(usage, " [{name}]{more}");
            }
        }
        if !self.subcommands.is_empty() {
            usage.push_str(" <COMMAND>");
        }
        usage
    }

    fn help(&self, path: &str) -> String {
        let mut out = String::new();
        if !self.about.is_empty() {
            let _ = writeln!(out, "{}\n", self.about);
        }
        let _ = writeln!(out, "Usage: {}", self.usage(path));
        if !self.subcommands.is_empty() {
            let mut rows: Vec<(String, String)> = self
                .subcommands
                .iter()
                .map(|c| (c.name.to_string(), c.about.to_string()))
                .collect();
            rows.push((
                "help".into(),
                "Print this message or the help of the given subcommand(s)".into(),
            ));
            table(&mut out, "Commands", &rows);
        }
        let rows: Vec<(String, String)> = self
            .args
            .iter()
            .filter(|a| a.kind == Kind::Positional)
            .map(|a| (a.help_spec(), a.help_text()))
            .collect();
        table(&mut out, "Arguments", &rows);
        let mut rows: Vec<(String, String)> = self
            .args
            .iter()
            .filter(|a| a.kind != Kind::Positional)
            .map(|a| (a.help_spec(), a.help_text()))
            .collect();
        rows.push(("-h, --help".into(), "Print help".into()));
        if self.version.is_some() {
            rows.push(("-V, --version".into(), "Print version".into()));
        }
        table(&mut out, "Options", &rows);
        out
    }
}

/// A section of help: a title and aligned rows.
fn table(out: &mut String, title: &str, rows: &[(String, String)]) {
    if rows.is_empty() {
        return;
    }
    let width = rows.iter().map(|(left, _)| left.len()).max().unwrap_or(0);
    let _ = writeln!(out, "\n{title}:");
    for (left, right) in rows {
        let _ = writeln!(out, "{}", format!("  {left:width$}  {right}").trim_end());
    }
}

/// The value after an option (`--pid 7`): the next argument, unless it
/// looks like an option.
fn next_value(args: &[String], i: &mut usize, arg: &Arg) -> Result<String, String> {
    match args.get(*i) {
        Some(value) if value == "-" || !value.starts_with('-') => {
            *i += 1;
            Ok(value.clone())
        }
        Some(value) => Err(format!(
            "a value is required for '{}' but none was supplied (for a value starting \
             with '-', write --{}={value})",
            arg.spec(),
            arg.id
        )),
        None => Err(format!(
            "a value is required for '{}' but none was supplied",
            arg.spec()
        )),
    }
}

#[derive(Clone, Debug)]
struct Entry {
    arg: Arg,
    values: Vec<String>,
    count: usize,
}

impl Entry {
    fn once(&mut self) -> Result<(), String> {
        self.count += 1;
        if self.count > 1 && !self.arg.multiple && self.arg.kind != Kind::Count {
            return Err(format!(
                "the argument '{}' cannot be used multiple times",
                self.arg.spec()
            ));
        }
        Ok(())
    }

    fn record_flag(&mut self) -> Result<(), String> {
        self.once()
    }

    fn record(&mut self, value: String) -> Result<(), String> {
        self.once()?;
        self.push(value);
        Ok(())
    }

    fn push(&mut self, value: String) {
        match self.arg.delimiter {
            Some(d) => self.values.extend(value.split(d).map(String::from)),
            None => self.values.push(value),
        }
    }
}

/// The parsed command line of a command.
#[derive(Clone, Debug)]
pub struct Matches {
    usage: String,
    entries: Vec<Entry>,
    subcommand: Option<(&'static str, Box<Matches>)>,
}

impl Matches {
    fn entry(&self, id: &str) -> &Entry {
        self.entries
            .iter()
            .find(|e| e.arg.id == id)
            .unwrap_or_else(|| panic!("no argument {id} in {}", self.usage))
    }

    fn parsed<T>(&self, entry: &Entry, value: &str) -> Result<T, Error>
    where
        T: FromStr,
        T::Err: Display,
    {
        value.parse().map_err(|e| {
            Error::usage(
                &format!("invalid value '{value}' for '{}': {e}", entry.arg.spec()),
                &self.usage,
            )
        })
    }

    /// The value of an option or argument (from the command line, its
    /// variable or its default).
    pub fn try_get<T>(&self, id: &str) -> Result<Option<T>, Error>
    where
        T: FromStr,
        T::Err: Display,
    {
        let entry = self.entry(id);
        entry
            .values
            .last()
            .map(|v| self.parsed(entry, v))
            .transpose()
    }

    /// [`Matches::try_get`], exiting on a value that does not parse.
    pub fn get<T>(&self, id: &str) -> Option<T>
    where
        T: FromStr,
        T::Err: Display,
    {
        self.try_get(id).unwrap_or_else(|e| e.exit())
    }

    /// The value of a required or defaulted option or argument.
    pub fn required<T>(&self, id: &str) -> T
    where
        T: FromStr,
        T::Err: Display,
    {
        self.get(id)
            .unwrap_or_else(|| panic!("{id} is neither required nor defaulted"))
    }

    /// Every value of a repeated or delimited option; `None` when absent.
    pub fn try_values<T>(&self, id: &str) -> Result<Option<Vec<T>>, Error>
    where
        T: FromStr,
        T::Err: Display,
    {
        let entry = self.entry(id);
        if entry.values.is_empty() {
            return Ok(None);
        }
        entry
            .values
            .iter()
            .map(|v| self.parsed(entry, v))
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// [`Matches::try_values`], exiting on a value that does not parse.
    pub fn values<T>(&self, id: &str) -> Option<Vec<T>>
    where
        T: FromStr,
        T::Err: Display,
    {
        self.try_values(id).unwrap_or_else(|e| e.exit())
    }

    pub fn flag(&self, id: &str) -> bool {
        self.entry(id).count > 0
    }

    /// How often a counted flag was given.
    pub fn count(&self, id: &str) -> usize {
        self.entry(id).count
    }

    /// The subcommand given and its arguments.
    pub fn subcommand(&self) -> Option<(&str, &Matches)> {
        self.subcommand.as_ref().map(|(name, m)| (*name, &**m))
    }
}

/// Help, a version, or a usage error, ready to print.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// `--help` (stdout, exit status 0).
    Help,
    /// `--version` (stdout, exit status 0).
    Version,
    /// A bad command line (stderr, exit status 2).
    Usage,
}

impl Error {
    fn help(text: String) -> Self {
        Self {
            kind: ErrorKind::Help,
            text,
        }
    }

    fn usage(message: &str, usage: &str) -> Self {
        Self {
            kind: ErrorKind::Usage,
            text: format!(
                "error: {message}\n\nUsage: {usage}\n\nFor more information, try '--help'.\n"
            ),
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Print it where it belongs and exit.
    pub fn exit(&self) -> ! {
        if self.kind == ErrorKind::Usage {
            eprint!("{}", self.text);
            std::process::exit(2);
        }
        print!("{}", self.text);
        std::process::exit(0);
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn cli() -> Command {
        Command::new("tool")
            .about("A tool")
            .version("1.2.3")
            .arg(Arg::count("verbose").short('v').help("More logs"))
            .subcommand(
                Command::new("serve")
                    .about("Serve.")
                    .arg(Arg::option("config").default("/etc/tool.toml"))
                    .arg(
                        Arg::option("listen")
                            .env("TOOL_LISTEN")
                            .default("127.0.0.1:80"),
                    )
                    .arg(Arg::option("pid").required())
                    .arg(Arg::option("secret-file").help("The secret"))
                    .arg(Arg::option("header").short('H').multiple())
                    .arg(Arg::option("models").delimiter(','))
                    .arg(Arg::flag("no-reload")),
            )
            .subcommand(
                Command::new("keys")
                    .arg(Arg::option("file").default("keys.json"))
                    .subcommand(Command::new("list"))
                    .subcommand(
                        Command::new("revoke")
                            .about("Revoke a key")
                            .arg(Arg::positional("id").required().help("Its id")),
                    ),
            )
    }

    fn parse(args: &[&str]) -> Result<Matches, Error> {
        parse_env(args, &[])
    }

    fn parse_env(args: &[&str], vars: &[(&str, &str)]) -> Result<Matches, Error> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let env = |name: &str| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        };
        cli().parse_args("tool", &args, &env)
    }

    fn usage_error(args: &[&str]) -> String {
        let e = parse(args).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Usage, "{e}");
        e.to_string()
    }

    #[test]
    fn options_flags_and_values() {
        let m = parse(&[
            "-vv",
            "serve",
            "--pid=7",
            "--secret-file",
            "/s",
            "-H",
            "a: 1",
            "-Hb: 2",
            "--models",
            "x,y",
            "--models=z",
            "--no-reload",
        ])
        .unwrap();
        assert_eq!(m.count("verbose"), 2);
        let (name, m) = m.subcommand().unwrap();
        assert_eq!(name, "serve");
        assert_eq!(m.required::<i32>("pid"), 7);
        assert_eq!(m.get::<PathBuf>("secret-file"), Some("/s".into()));
        assert_eq!(m.required::<String>("config"), "/etc/tool.toml");
        assert_eq!(m.values::<String>("header").unwrap(), ["a: 1", "b: 2"]);
        assert_eq!(m.values::<String>("models").unwrap(), ["x", "y", "z"]);
        assert!(m.flag("no-reload"));

        let m = parse(&["-v", "-v", "-v", "serve", "--pid", "1"]).unwrap();
        assert_eq!(m.count("verbose"), 3);
        let m = m.subcommand().unwrap().1;
        assert_eq!(m.values::<String>("models"), None);
        assert_eq!(m.get::<String>("secret-file"), None);
        assert!(!m.flag("no-reload"));
    }

    #[test]
    fn nested_subcommands_and_positionals() {
        let m = parse(&["keys", "--file", "k.json", "revoke", "--", "-k1"]).unwrap();
        let (_, keys) = m.subcommand().unwrap();
        assert_eq!(keys.required::<String>("file"), "k.json");
        let (name, revoke) = keys.subcommand().unwrap();
        assert_eq!(
            (name, revoke.required::<String>("id")),
            ("revoke", "-k1".into())
        );
        let m = parse(&["keys", "list"]).unwrap();
        assert_eq!(
            m.subcommand().unwrap().1.required::<String>("file"),
            "keys.json"
        );
    }

    #[test]
    fn environment_before_default() {
        let listen = |vars: &[(&str, &str)], args: &[&str]| {
            let m = parse_env(&[&["serve", "--pid", "1"], args].concat(), vars).unwrap();
            m.subcommand().unwrap().1.required::<String>("listen")
        };
        assert_eq!(listen(&[], &[]), "127.0.0.1:80");
        assert_eq!(listen(&[("TOOL_LISTEN", "0.0.0.0:1")], &[]), "0.0.0.0:1");
        assert_eq!(listen(&[("TOOL_LISTEN", "")], &[]), "127.0.0.1:80");
        let given = listen(&[("TOOL_LISTEN", "0.0.0.0:1")], &["--listen", "[::1]:2"]);
        assert_eq!(given, "[::1]:2");
    }

    #[test]
    fn usage_errors() {
        let e = usage_error(&["serve", "--pid", "1", "--nope"]);
        assert!(
            e.starts_with("error: unexpected argument '--nope' found\n"),
            "{e}"
        );
        assert!(
            e.contains("\nUsage: tool serve [OPTIONS] --pid <PID>\n"),
            "{e}"
        );
        assert!(usage_error(&["serve", "--pid"]).contains("a value is required for '--pid <PID>'"));
        assert!(usage_error(&["serve", "--pid", "-v"]).contains("write --pid=-v"));
        assert!(usage_error(&["serve"]).contains("not provided:\n  --pid <PID>\n"));
        assert!(usage_error(&["serve", "--pid", "1", "--pid", "2"]).contains("multiple times"));
        assert!(
            usage_error(&["serve", "--pid", "1", "--no-reload=yes"]).contains("unexpected value")
        );
        assert!(usage_error(&["-x"]).contains("unexpected argument '-x'"));
        assert!(usage_error(&["start"]).contains("unrecognized subcommand 'start'"));
        assert!(usage_error(&["keys", "revoke", "a", "b"]).contains("unexpected argument 'b'"));
        assert!(usage_error(&["-v"]).contains("'tool' requires a subcommand"));
        assert!(usage_error(&["keys"]).contains("Commands:\n  list"));

        let m = parse(&["serve", "--pid", "x"]).unwrap();
        let e = m.subcommand().unwrap().1.try_get::<i32>("pid").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Usage);
        assert!(
            e.to_string()
                .starts_with("error: invalid value 'x' for '--pid <PID>': invalid digit"),
            "{e}"
        );
    }

    #[test]
    fn help_and_version() {
        let help = |args: &[&str]| {
            let e = parse(args).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Help);
            e.to_string()
        };
        assert_eq!(
            help(&["--help"]),
            "A tool

Usage: tool [OPTIONS] <COMMAND>

Commands:
  serve  Serve.
  keys
  help   Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  More logs
  -h, --help        Print help
  -V, --version     Print version
"
        );
        assert_eq!(
            help(&["serve", "-h"]),
            "Serve.

Usage: tool serve [OPTIONS] --pid <PID>

Options:
      --config <CONFIG>            [default: /etc/tool.toml]
      --listen <LISTEN>            [env: TOOL_LISTEN] [default: 127.0.0.1:80]
      --pid <PID>
      --secret-file <SECRET_FILE>  The secret
  -H, --header <HEADER>
      --models <MODELS>
      --no-reload
  -h, --help                       Print help
"
        );
        let revoke = help(&["keys", "revoke", "--help"]);
        assert!(
            revoke.starts_with(
                "Revoke a key\n\nUsage: tool keys revoke <ID>\n\nArguments:\n  <ID>  Its id\n"
            ),
            "{revoke}"
        );
        assert_eq!(help(&["help", "keys", "revoke"]), revoke);
        assert!(usage_error(&["help", "nope"]).contains("unrecognized subcommand 'nope'"));
        // Help wins over missing arguments.
        assert!(help(&["serve", "--help"]).contains("--pid"));

        let e = parse(&["--version"]).unwrap_err();
        assert_eq!(
            (e.kind(), e.to_string()),
            (ErrorKind::Version, "tool 1.2.3\n".into())
        );
        assert!(usage_error(&["serve", "--version"]).contains("unexpected argument"));
    }
}
