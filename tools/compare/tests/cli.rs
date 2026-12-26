//! `wafi_common::cli` against `clap` 4.6.10 (which the binaries used,
//! derived): the same command line declared in both (options with long
//! and short names, values inline or apart, flags, counted flags,
//! repeated and comma-delimited options, defaults, positional arguments,
//! nested subcommands, required ones), and random command lines from
//! those pieces and others: the outcome (values, flags, counts, the
//! subcommand; or help, version, a usage error) must agree.
//!
//! Deliberate differences (README.md): ours takes no option value that
//! starts with `-` unless written `--opt=-x` (clap takes `-1` and other
//! negative numbers too, and `--opt -` the same as ours); a lone `-`
//! value is a value in both. After `--`, ours still reads a subcommand's
//! name (clap reads only positional arguments). Where a line both asks
//! for help and has a usage error, ours reports whichever comes first,
//! clap the help (and `help help` is help to clap, an unknown subcommand
//! to ours). Help and error texts are not compared, only their kind. (A positional argument declared
//! `multiple()` takes one value in ours: no binary declares one; noted in
//! the report.)

use clap::{Arg as ClapArg, ArgAction, Command as ClapCommand};
use wafi_common::cli::{Arg, Command, ErrorKind, Matches};
use wafi_compare::{Rng, each, same};

fn ours() -> Command {
    Command::new("wafi")
        .version("1.0")
        .arg(Arg::option("config").short('c').default("wafi.toml"))
        .arg(Arg::count("verbose").short('v'))
        .arg(Arg::flag("dry-run").short('n'))
        .arg(Arg::option("tag").multiple().delimiter(','))
        .subcommand(
            Command::new("run")
                .arg(Arg::option("threads").short('t'))
                .arg(Arg::flag("quiet").short('q'))
                .arg(Arg::positional("file")),
        )
        .subcommand(
            Command::new("guard")
                .subcommand(Command::new("fetch-model").arg(Arg::option("dir").required())),
        )
}

fn theirs() -> ClapCommand {
    ClapCommand::new("wafi")
        .version("1.0")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            ClapArg::new("config")
                .long("config")
                .short('c')
                .default_value("wafi.toml")
                .action(ArgAction::Set),
        )
        .arg(
            ClapArg::new("verbose")
                .long("verbose")
                .short('v')
                .action(ArgAction::Count),
        )
        .arg(
            ClapArg::new("dry-run")
                .long("dry-run")
                .short('n')
                .action(ArgAction::SetTrue),
        )
        .arg(
            ClapArg::new("tag")
                .long("tag")
                .value_delimiter(',')
                .action(ArgAction::Append),
        )
        .subcommand(
            ClapCommand::new("run")
                .arg(
                    ClapArg::new("threads")
                        .long("threads")
                        .short('t')
                        .action(ArgAction::Set),
                )
                .arg(
                    ClapArg::new("quiet")
                        .long("quiet")
                        .short('q')
                        .action(ArgAction::SetTrue),
                )
                .arg(ClapArg::new("file").action(ArgAction::Set)),
        )
        .subcommand(
            ClapCommand::new("guard")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    ClapCommand::new("fetch-model").arg(
                        ClapArg::new("dir")
                            .long("dir")
                            .required(true)
                            .action(ArgAction::Set),
                    ),
                ),
        )
}

/// An argument as parsed: id, values, flag, count.
type Read = (String, Option<Vec<String>>, bool, usize);

/// What a parse came to, comparably.
#[derive(Debug, PartialEq)]
enum Outcome {
    Help,
    Version,
    Usage,
    /// Each command's arguments, along the subcommands.
    Parsed(Vec<(String, Vec<Read>)>),
}

/// A command's argument ids: (command, value ids, flag ids, count ids).
type Ids = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

/// The ids of each command's arguments, by kind.
const IDS: &[Ids] = &[
    // (command, value ids, flag ids, count ids)
    ("wafi", &["config", "tag"], &["dry-run"], &["verbose"]),
    ("run", &["threads", "file"], &["quiet"], &[]),
    ("guard", &[], &[], &[]),
    ("fetch-model", &["dir"], &[], &[]),
];

fn of_ours(args: &[String]) -> Outcome {
    let matches = match ours().try_parse_from(args.iter().cloned()) {
        Ok(m) => m,
        Err(e) => {
            return match e.kind() {
                ErrorKind::Help => Outcome::Help,
                ErrorKind::Version => Outcome::Version,
                _ => Outcome::Usage,
            };
        }
    };
    let mut out = Vec::new();
    let (mut name, mut m): (&str, &Matches) = ("wafi", &matches);
    loop {
        let (_, values, flags, counts) = IDS.iter().find(|i| i.0 == name).unwrap();
        let mut row = Vec::new();
        for id in *values {
            row.push((id.to_string(), m.values::<String>(id), false, 0));
        }
        for id in *flags {
            row.push((id.to_string(), None, m.flag(id), 0));
        }
        for id in *counts {
            row.push((id.to_string(), None, false, m.count(id)));
        }
        out.push((name.to_string(), row));
        match m.subcommand() {
            Some((sub, next)) => (name, m) = (sub, next),
            None => break,
        }
    }
    Outcome::Parsed(out)
}

fn of_theirs(args: &[String]) -> Outcome {
    let full = std::iter::once("wafi".to_string()).chain(args.iter().cloned());
    let matches = match theirs().try_get_matches_from(full) {
        Ok(m) => m,
        Err(e) => {
            use clap::error::ErrorKind as K;
            return match e.kind() {
                K::DisplayHelp => Outcome::Help,
                K::DisplayVersion => Outcome::Version,
                K::DisplayHelpOnMissingArgumentOrSubcommand => Outcome::Usage,
                _ => Outcome::Usage,
            };
        }
    };
    let mut out = Vec::new();
    let (mut name, mut m) = ("wafi".to_string(), &matches);
    loop {
        let (_, values, flags, counts) = IDS.iter().find(|i| i.0 == name).unwrap();
        let mut row = Vec::new();
        for id in *values {
            let v = m
                .get_many::<String>(id)
                .map(|v| v.cloned().collect::<Vec<_>>());
            row.push((id.to_string(), v, false, 0));
        }
        for id in *flags {
            row.push((id.to_string(), None, m.get_flag(id), 0));
        }
        for id in *counts {
            row.push((id.to_string(), None, false, usize::from(m.get_count(id))));
        }
        out.push((name.clone(), row));
        match m.subcommand() {
            Some((sub, next)) => {
                name = sub.to_string();
                m = next;
            }
            None => break,
        }
    }
    Outcome::Parsed(out)
}

/// A command line from the pieces both read, and some neither knows.
fn command_line(rng: &mut Rng, _: usize) -> Vec<String> {
    const PIECES: &[&str] = &[
        "--config",
        "x.toml",
        "-c",
        "-cy.toml",
        "-c=z.toml",
        "--config=w.toml",
        "-v",
        "-vv",
        "-vn",
        "-nv",
        "--verbose",
        "--dry-run",
        "-n",
        "--tag",
        "a,b",
        "--tag=c",
        "--tag=",
        "--",
        "-",
        "file",
        "f2",
        "--unknown",
        "-x",
        "run",
        "guard",
        "fetch-model",
        "--dir",
        "/tmp/m",
        "--dir=/srv",
        "help",
        "-h",
        "--help",
        "-V",
        "--version",
        "--threads",
        "4",
        "-t8",
        "-t",
        "-q",
        "--quiet",
        "--dry-run=1",
        "run",
        "",
        " ",
        "-vq",
        "--=x",
        "-c-",
    ];
    let n = rng.usize(0..7);
    let mut args: Vec<String> = (0..n)
        .map(|_| PIECES[rng.usize(..PIECES.len())].to_string())
        .collect();
    // Most lines name a subcommand somewhere, as real ones do.
    if rng.u8(..3) != 0 {
        let at = rng.usize(..=args.len());
        args.insert(at, ["run", "guard"][rng.usize(..2)].to_string());
    }
    args
}

/// Whether the line gives an option a value starting with `-` other than
/// `-` itself, apart from the option (see above).
fn hyphen_value(args: &[String]) -> bool {
    let takes = ["--config", "-c", "--tag", "--dir", "--threads", "-t"];
    args.windows(2)
        .any(|w| takes.contains(&w[0].as_str()) && w[1].starts_with('-') && w[1] != "-")
        // `--` then a subcommand (see above).
        || args.iter().skip_while(|a| *a != "--").any(|a| a == "run" || a == "guard" || a == "help")
}

#[test]
fn command_lines_agree() {
    let (mut compared, mut skipped) = (0, 0);
    each("cli", 200_000, command_line, |args| {
        if hyphen_value(args) {
            skipped += 1;
            return Ok(());
        }
        compared += 1;
        let (ours, theirs) = (of_ours(args), of_theirs(args));
        // Help asked for on a line with a usage error: ours reports what
        // comes first, clap the help (see above).
        let asks_help = args
            .iter()
            .any(|a| a == "-h" || a == "--help" || a == "help");
        if asks_help
            && matches!(
                (&ours, &theirs),
                (Outcome::Usage, Outcome::Help) | (Outcome::Help, Outcome::Usage)
            )
        {
            return Ok(());
        }
        same("outcome", ours, theirs)
    });
    eprintln!("cli: {compared} compared, {skipped} with hyphen values");
}
