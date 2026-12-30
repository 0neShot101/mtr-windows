// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/mtr.c, ui/utils.c and ui/asn.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Command line and `MTR_OPTIONS` parsing.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;
use std::time::Duration;

use lexopt::Arg::{Long, Short, Value};

use crate::address::Family;
use crate::fields;
use crate::trace::{MAX_ADDRESSES, MAX_PACKET, MIN_PACKET, Protocol, TraceSettings};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCALE_THRESHOLDS: usize = 9;
pub const DISPLAY_MODES: u8 = 4;

const MAX_TTL: i32 = 255;
const MIN_LOCAL_PORT: i32 = 1024;
const MAX_IPINFO_FIELDS: usize = 5;
const HIGHEST_IPINFO_FIELD: i32 = 4;
/// Longer waits than this behave the same and could overflow time arithmetic.
const LONGEST_WAIT_SECONDS: f64 = 1e9;

/// Rounds per log record, about a minute at the default interval.
const LOG_CYCLES: i32 = 60;
const BYTES_PER_MEGABYTE: u64 = 1_000_000;
const MAX_LOG_MEGABYTES: i32 = 10_000;
const MAX_LOG_FILES: i32 = 1000;

const FAST_SCALE: [i32; SCALE_THRESHOLDS] = [1, 2, 3, 4, 5, 10, 20, 40, 80];
const AVERAGE_SCALE: [i32; SCALE_THRESHOLDS] = [5, 15, 25, 35, 45, 55, 101, 200, 400];
const SLOW_SCALE: [i32; SCALE_THRESHOLDS] = [50, 100, 150, 200, 300, 500, 750, 1000, 2000];

pub const USAGE: &str = "
Usage:
 mtr [options] hostname[:port]

 -F, --filename FILE              read hostname(s) from a file
 -4, --inet                       use IPv4 only
 -6, --inet6                      use IPv6 only
 -u, --udp                        use UDP instead of ICMP echo
 -T, --tcp                        use TCP instead of ICMP echo
 -I, --interface NAME             use named network interface, such as Wi-Fi
 -a, --address ADDRESS            bind the outgoing socket to ADDRESS
 -f, --first-ttl NUMBER           set what TTL to start
 -m, --max-ttl NUMBER             maximum number of hops
 -D, --due-ttl NUMBER             set what TTL must be reached
 -U, --max-unknown NUMBER         maximum unknown host
 -E, --max-display-path NUMBER    maximum number of ECMP paths to display
 -P, --port PORT                  target port number for TCP or UDP
 -L, --localport LOCALPORT        source port number for UDP, first one for TCP
 -s, --psize PACKETSIZE           set the packet size used for probing
 -B, --bitpattern NUMBER          set bit pattern to use in payload
 -i, --interval SECONDS           ICMP echo request interval
 -G, --gracetime SECONDS          number of seconds to wait for responses
 -Q, --tos NUMBER                 type of service field in IP header
 -Z, --timeout SECONDS            seconds to wait for each probe (TCP: at most 3)
     --cache SECONDS              skip recently seen hops for SECONDS
 -r, --report                     output using report mode
 -w, --report-wide                output wide report
     --report-on-exit             print report after the live screen exits
 -c, --report-cycles COUNT        set the number of pings sent
 -j, --json                       output json
 -x, --xml                        output xml
 -C, --csv                        output comma separated values
 -l, --raw                        output raw format
 -p, --split                      split output
 -t, --curses                     use the live screen
     --displaymode MODE           select initial display mode (0 - 3)
     --compact                    start the live screen in compact mode
     --scale SCALE                set stripchart scale thresholds
     --color WHEN                 colour results: auto, always or never
     --diagnosis WHEN             explain problems: auto, always or never;
                                  'always' also adds the diagnosis to --json
     --parallel                   trace all hosts at once and compare them
     --check                      print one line per host and exit with 0 for ok,
                                  1 for warning, 2 for critical, 3 for unknown
     --html FILE                  also save a standalone HTML report to FILE
     --log FOLDER                 trace until stopped and write logs to FOLDER, one
                                  record per -c rounds (default 60); JSON with -j
     --log-size MEGABYTES         start a new log file at this size (default 10)
     --log-files NUMBER           old log files to keep (default 5)
     --background                 with --log: run without a window
     --stop FOLDER                stop the mtr that writes logs to FOLDER
 -n, --no-dns                     do not resolve host names
 -b, --show-ips                   show IP numbers and host names
 -o, --order FIELDS               select output fields
 -y, --ipinfo FIELDS              select IP information fields in output
 -z, --aslookup                   display AS number
     --ipinfo_provider4           provider for IPv4 AS lookups
     --ipinfo_provider6           provider for IPv6 AS lookups
 -h, --help                       display this help and exit
 -v, --version                    output version information and exit

Options can also be set in the MTR_OPTIONS environment variable.

mtr-windows is an unofficial port and not affiliated with the mtr project.
It is free software under the GNU GPL version 2 and comes without any warranty.
";

const FEATURES: &str = "features:
  ipv6     yes
  curses   yes
  cursesw  yes
  braille  yes
  gtk      no
  json     yes
  ipinfo   yes
  mark     no
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Live,
    Report,
    Json,
    Xml,
    Csv,
    Raw,
    Split,
    /// One status line per target, for monitoring systems.
    Check,
}

impl Mode {
    /// Interactive modes run until the user quits.
    pub fn is_interactive(self) -> bool {
        matches!(self, Mode::Live | Mode::Split)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum When {
    Auto,
    Always,
    Never,
}

impl When {
    pub fn resolve(self, automatic: bool) -> bool {
        match self {
            When::Auto => automatic,
            When::Always => true,
            When::Never => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub port: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub targets: Vec<Target>,
    pub mode: Mode,
    pub family: Option<Family>,
    pub trace: TraceSettings,
    pub interface: Option<String>,
    pub source: Option<String>,
    pub cycles: i32,
    /// `-c` was given, so the live screen stops too.
    pub cycles_forced: bool,
    pub interval: f64,
    pub grace: f64,
    pub wide: bool,
    pub report_on_exit: bool,
    pub display_mode: u8,
    pub compact: bool,
    /// Fixed graph thresholds in microseconds.
    pub scale: Option<[i32; SCALE_THRESHOLDS]>,
    pub dns: bool,
    pub show_ips: bool,
    pub order: String,
    pub max_display_paths: usize,
    pub ipinfo: Vec<u8>,
    pub provider4: String,
    pub provider6: String,
    pub color: When,
    pub diagnosis: When,
    /// Trace all targets at once instead of one after another.
    pub parallel: bool,
    /// Report the result through the exit code.
    pub check: bool,
    pub html: Option<PathBuf>,
    /// Folder for the logs of a trace that runs until it is stopped.
    pub log: Option<PathBuf>,
    /// Size limit of a log file in bytes.
    pub log_size: u64,
    /// Number of full log files to keep.
    pub log_files: u32,
    pub background: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            mode: Mode::Live,
            family: None,
            trace: TraceSettings::default(),
            interface: None,
            source: None,
            cycles: 10,
            cycles_forced: false,
            interval: 1.0,
            grace: 5.0,
            wide: false,
            report_on_exit: false,
            display_mode: 0,
            compact: false,
            scale: None,
            dns: true,
            show_ips: false,
            order: fields::DEFAULT_ORDER.to_owned(),
            max_display_paths: 8,
            ipinfo: Vec::new(),
            provider4: "origin.asn.cymru.com".to_owned(),
            provider6: "origin6.asn.cymru.com".to_owned(),
            color: When::Auto,
            diagnosis: When::Auto,
            parallel: false,
            check: false,
            html: None,
            log: None,
            log_size: 10 * BYTES_PER_MEGABYTE,
            log_files: 5,
            background: false,
        }
    }
}

#[derive(Debug)]
pub enum Command {
    Run(Box<Options>),
    /// Stop the mtr that writes logs to this folder.
    Stop(PathBuf),
    Help,
    Version {
        verbose: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    /// A bad value; the message says which.
    Invalid(String),
    /// An unknown option or missing argument; the usage text follows.
    Usage(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Invalid(message) | CliError::Usage(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for CliError {}

impl From<lexopt::Error> for CliError {
    fn from(error: lexopt::Error) -> Self {
        CliError::Usage(error.to_string())
    }
}

type Result<T, E = CliError> = std::result::Result<T, E>;

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(CliError::Invalid(message.into()))
}

pub fn version_text(verbose: bool) -> String {
    let features = if verbose { FEATURES } else { "" };

    format!("mtr {VERSION} (mtr-windows, an unofficial Windows port)\n{features}")
}

pub fn seconds(value: f64) -> Duration {
    Duration::from_secs_f64(value.clamp(0.0, LONGEST_WAIT_SECONDS))
}

/// Whether to colour text that goes to standard output.
pub fn use_color(when: When) -> bool {
    let is_allowed = std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());

    when.resolve(is_allowed && io::stdout().is_terminal())
}

/// Parses `MTR_OPTIONS` and then the command line, so the command line wins.
pub fn parse(
    environment: Option<&str>,
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Command> {
    let mut parser = OptionParser::default();

    if let Some(text) = environment {
        let words = split_words(text)?;

        // Upstream takes only options, not hosts, from the environment.
        if let Some(command) = parser.parse(words.into_iter().map(OsString::from), |_| {})? {
            return Ok(command);
        }
    }

    let mut names = Vec::new();
    let command = parser.parse(arguments, |name| names.push(name))?;

    if let Some(command) = command {
        return Ok(command);
    }

    if let Some(folder) = parser.stop {
        return Ok(Command::Stop(folder));
    }

    parser.names.append(&mut names);

    // The background process has no standard input to read the names from again.
    if parser.reads_stdin && parser.options.background {
        return invalid("--background cannot be combined with -F -");
    }

    // These options produce their result without a screen, so they do not open one by default.
    if !parser.has_mode && parser.options.check {
        parser.options.mode = Mode::Check;
    } else if !parser.has_mode && (parser.options.html.is_some() || parser.options.log.is_some()) {
        parser.options.mode = Mode::Report;
    }

    let options = finish(parser.options, parser.names)?;

    Ok(Command::Run(Box::new(options)))
}

/// Splits `MTR_OPTIONS` on blanks, honouring quotes and backslashes.
fn split_words(text: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut characters = text.chars().peekable();

    while let Some(character) = characters.next() {
        if quote.is_none() && character.is_ascii_whitespace() {
            words.extend(word.take());
            continue;
        }

        let current = word.get_or_insert_default();

        match character {
            _ if quote == Some(character) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(character),
            '\\' if characters.peek().is_some() => current.extend(characters.next()),
            _ => current.push(character),
        }
    }

    if quote.is_some() {
        return invalid("unterminated quote in MTR_OPTIONS");
    }

    words.extend(word);
    Ok(words)
}

#[derive(Default)]
struct OptionParser {
    options: Options,
    /// Hosts read with `-F`, which come before those on the command line.
    names: Vec<String>,
    /// An output mode was chosen explicitly.
    has_mode: bool,
    /// `-F -` was given.
    reads_stdin: bool,
    stop: Option<PathBuf>,
}

impl OptionParser {
    /// Returns a command when `-h` or `-v` ends processing early.
    fn parse(
        &mut self,
        arguments: impl IntoIterator<Item = OsString>,
        mut positional: impl FnMut(String),
    ) -> Result<Option<Command>> {
        let mut parser =
            lexopt::Parser::from_args(arguments.into_iter().collect::<Vec<OsString>>());
        let mut versions = 0;

        while let Some(argument) = parser.next()? {
            match argument {
                Short('h') | Long("help") => return Ok(Some(Command::Help)),
                Short('v') | Long("version") => versions += 1,
                Value(name) => positional(text(name)?),
                Short(short) => self.apply(short_id(short)?, &mut parser)?,
                Long(long) => {
                    let id = long_id(long)?;
                    self.apply(id, &mut parser)?;
                }
            }
        }

        if versions == 0 {
            return Ok(None);
        }

        Ok(Some(Command::Version {
            verbose: versions > 1,
        }))
    }

    fn apply(&mut self, id: Id, parser: &mut lexopt::Parser) -> Result<()> {
        match id {
            Id::Flag(flag) => self.apply_flag(flag),
            Id::Probe(option) => {
                let value = text(parser.value()?)?;
                self.apply_probe(option, &value)
            }
            Id::Display(option) => {
                let value = text(parser.value()?)?;
                self.apply_display(option, value)
            }
        }
    }

    fn apply_flag(&mut self, flag: Flag) -> Result<()> {
        let options = &mut self.options;

        match flag {
            Flag::Inet => options.family = Some(Family::V4),
            Flag::Inet6 => options.family = Some(Family::V6),
            Flag::Udp => return self.select_protocol(Protocol::Udp),
            Flag::Tcp => return self.select_protocol(Protocol::Tcp),
            Flag::Mode(mode) => {
                options.mode = mode;
                self.has_mode = true;
            }
            Flag::ReportWide => {
                options.wide = true;
                options.mode = Mode::Report;
                self.has_mode = true;
            }
            Flag::Parallel => options.parallel = true,
            Flag::Check => options.check = true,
            Flag::Background => options.background = true,
            Flag::ReportOnExit => options.report_on_exit = true,
            Flag::Compact => options.compact = true,
            Flag::NoDns => options.dns = false,
            Flag::ShowIps => options.show_ips = true,
            Flag::AsLookup => options.ipinfo = vec![0],
            Flag::Mpls => {
                return invalid(
                    "MPLS labels are not available on Windows: the system discards ICMP extension data",
                );
            }
        }

        Ok(())
    }

    fn select_protocol(&mut self, protocol: Protocol) -> Result<()> {
        if self.options.trace.protocol != Protocol::Icmp {
            return invalid("-u , -T and -S are mutually exclusive");
        }

        self.options.trace.protocol = protocol;
        Ok(())
    }

    fn apply_probe(&mut self, option: ProbeOption, value: &str) -> Result<()> {
        let options = &mut self.options;
        let trace = &mut options.trace;

        match option {
            ProbeOption::Interface => options.interface = Some(value.to_owned()),
            ProbeOption::Address => options.source = Some(value.to_owned()),
            ProbeOption::Filename => {
                self.names.extend(read_names(value)?);
                self.reads_stdin |= value == "-";
            }
            ProbeOption::FirstTtl => trace.first_ttl = ttl(integer(value)?),
            ProbeOption::MaxTtl => trace.max_ttl = ttl(integer(value)?),
            ProbeOption::DueTtl => {
                let due = integer(value)?;

                if due <= 0 {
                    return invalid("due TTL must be greater than 0");
                }

                trace.due_ttl = ttl(due);
            }
            ProbeOption::MaxUnknown => trace.max_unknown = integer(value)?.max(1),
            ProbeOption::Port => trace.port = Some(port(integer(value)?, 1)?),
            ProbeOption::LocalPort => {
                trace.local_port = Some(port(integer(value)?, MIN_LOCAL_PORT)?);
            }
            ProbeOption::Size => {
                let size = integer(value)?;

                if !is_valid_size(size) {
                    return invalid(format!("value of of range ({MIN_PACKET} - {MAX_PACKET})"));
                }

                trace.packet_size = size;
            }
            ProbeOption::BitPattern => trace.bit_pattern = in_range(value, -1, 255)?,
            ProbeOption::Tos => trace.tos = in_range(value, 0, 255)? as u8,
            ProbeOption::Interval => options.interval = positive_seconds(value)?,
            ProbeOption::Grace => options.grace = positive_seconds(value)?,
            ProbeOption::Timeout => {
                trace.timeout = Duration::from_secs(integer(value)?.max(0) as u64);
            }
            ProbeOption::Cache => {
                let lifetime = integer(value)?;

                if lifetime <= 0 {
                    return invalid("cache timeout must be positive");
                }

                trace.cache = Some(Duration::from_secs(lifetime as u64));
            }
            ProbeOption::Cycles => {
                options.cycles = integer(value)?;
                options.cycles_forced = true;
            }
        }

        Ok(())
    }

    fn apply_display(&mut self, option: DisplayOption, value: String) -> Result<()> {
        let options = &mut self.options;

        match option {
            DisplayOption::MaxPaths => {
                options.max_display_paths =
                    integer(&value)?.clamp(0, MAX_ADDRESSES as i32) as usize;
            }
            DisplayOption::DisplayMode => {
                options.display_mode = in_range(&value, 0, i32::from(DISPLAY_MODES) - 1)? as u8;
            }
            DisplayOption::Scale => options.scale = Some(parse_scale(&value)?),
            DisplayOption::Order => options.order = parse_order(value)?,
            DisplayOption::IpInfo => options.ipinfo = parse_ipinfo(&value)?,
            DisplayOption::Provider4 => options.provider4 = value,
            DisplayOption::Provider6 => options.provider6 = value,
            DisplayOption::Color => options.color = parse_when(&value)?,
            DisplayOption::Html => options.html = Some(PathBuf::from(value)),
            DisplayOption::Log => options.log = Some(PathBuf::from(value)),
            DisplayOption::LogSize => {
                let megabytes = in_range(&value, 1, MAX_LOG_MEGABYTES)? as u64;
                options.log_size = megabytes * BYTES_PER_MEGABYTE;
            }
            DisplayOption::LogFiles => {
                options.log_files = in_range(&value, 1, MAX_LOG_FILES)? as u32;
            }
            DisplayOption::Stop => self.stop = Some(PathBuf::from(value)),
            DisplayOption::Diagnosis => options.diagnosis = parse_when(&value)?,
        }

        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Id {
    Flag(Flag),
    Probe(ProbeOption),
    Display(DisplayOption),
}

#[derive(Clone, Copy)]
enum Flag {
    Inet,
    Inet6,
    Udp,
    Tcp,
    Mode(Mode),
    ReportWide,
    ReportOnExit,
    Compact,
    NoDns,
    ShowIps,
    AsLookup,
    Mpls,
    Parallel,
    Check,
    Background,
}

#[derive(Clone, Copy)]
enum ProbeOption {
    Interface,
    Address,
    Filename,
    FirstTtl,
    MaxTtl,
    DueTtl,
    MaxUnknown,
    Port,
    LocalPort,
    Size,
    BitPattern,
    Tos,
    Interval,
    Grace,
    Timeout,
    Cache,
    Cycles,
}

#[derive(Clone, Copy)]
enum DisplayOption {
    MaxPaths,
    DisplayMode,
    Scale,
    Order,
    IpInfo,
    Provider4,
    Provider6,
    Color,
    Diagnosis,
    Html,
    Log,
    LogSize,
    LogFiles,
    Stop,
}

/// Options as `(short, long, meaning)`; a missing short name is `None`.
const OPTION_TABLE: &[(Option<char>, &str, Id)] = &[
    (Some('4'), "inet", Id::Flag(Flag::Inet)),
    (Some('6'), "inet6", Id::Flag(Flag::Inet6)),
    (Some('F'), "filename", Id::Probe(ProbeOption::Filename)),
    (Some('r'), "report", Id::Flag(Flag::Mode(Mode::Report))),
    (Some('w'), "report-wide", Id::Flag(Flag::ReportWide)),
    (None, "report-on-exit", Id::Flag(Flag::ReportOnExit)),
    (Some('x'), "xml", Id::Flag(Flag::Mode(Mode::Xml))),
    (Some('t'), "curses", Id::Flag(Flag::Mode(Mode::Live))),
    (Some('l'), "raw", Id::Flag(Flag::Mode(Mode::Raw))),
    (Some('C'), "csv", Id::Flag(Flag::Mode(Mode::Csv))),
    (Some('j'), "json", Id::Flag(Flag::Mode(Mode::Json))),
    (Some('p'), "split", Id::Flag(Flag::Mode(Mode::Split))),
    (None, "displaymode", Id::Display(DisplayOption::DisplayMode)),
    (None, "compact", Id::Flag(Flag::Compact)),
    (None, "scale", Id::Display(DisplayOption::Scale)),
    (None, "color", Id::Display(DisplayOption::Color)),
    (None, "diagnosis", Id::Display(DisplayOption::Diagnosis)),
    (None, "parallel", Id::Flag(Flag::Parallel)),
    (None, "check", Id::Flag(Flag::Check)),
    (None, "html", Id::Display(DisplayOption::Html)),
    (None, "log", Id::Display(DisplayOption::Log)),
    (None, "log-size", Id::Display(DisplayOption::LogSize)),
    (None, "log-files", Id::Display(DisplayOption::LogFiles)),
    (None, "background", Id::Flag(Flag::Background)),
    (None, "stop", Id::Display(DisplayOption::Stop)),
    (Some('n'), "no-dns", Id::Flag(Flag::NoDns)),
    (Some('b'), "show-ips", Id::Flag(Flag::ShowIps)),
    (Some('o'), "order", Id::Display(DisplayOption::Order)),
    (Some('y'), "ipinfo", Id::Display(DisplayOption::IpInfo)),
    (Some('z'), "aslookup", Id::Flag(Flag::AsLookup)),
    (
        None,
        "ipinfo_provider4",
        Id::Display(DisplayOption::Provider4),
    ),
    (
        None,
        "ipinfo_provider6",
        Id::Display(DisplayOption::Provider6),
    ),
    (Some('i'), "interval", Id::Probe(ProbeOption::Interval)),
    (Some('c'), "report-cycles", Id::Probe(ProbeOption::Cycles)),
    (Some('s'), "psize", Id::Probe(ProbeOption::Size)),
    (Some('B'), "bitpattern", Id::Probe(ProbeOption::BitPattern)),
    (Some('Q'), "tos", Id::Probe(ProbeOption::Tos)),
    (Some('e'), "mpls", Id::Flag(Flag::Mpls)),
    (Some('I'), "interface", Id::Probe(ProbeOption::Interface)),
    (Some('a'), "address", Id::Probe(ProbeOption::Address)),
    (Some('f'), "first-ttl", Id::Probe(ProbeOption::FirstTtl)),
    (Some('m'), "max-ttl", Id::Probe(ProbeOption::MaxTtl)),
    (Some('D'), "due-ttl", Id::Probe(ProbeOption::DueTtl)),
    (Some('U'), "max-unknown", Id::Probe(ProbeOption::MaxUnknown)),
    (
        Some('E'),
        "max-display-path",
        Id::Display(DisplayOption::MaxPaths),
    ),
    (Some('u'), "udp", Id::Flag(Flag::Udp)),
    (Some('T'), "tcp", Id::Flag(Flag::Tcp)),
    (Some('P'), "port", Id::Probe(ProbeOption::Port)),
    (Some('L'), "localport", Id::Probe(ProbeOption::LocalPort)),
    (Some('Z'), "timeout", Id::Probe(ProbeOption::Timeout)),
    (Some('G'), "gracetime", Id::Probe(ProbeOption::Grace)),
    (None, "cache", Id::Probe(ProbeOption::Cache)),
];

fn short_id(short: char) -> Result<Id> {
    OPTION_TABLE
        .iter()
        .find(|(name, _, _)| *name == Some(short))
        .map(|(_, _, id)| *id)
        .ok_or_else(|| CliError::Usage(format!("invalid option -- '{short}'")))
}

fn long_id(long: &str) -> Result<Id> {
    OPTION_TABLE
        .iter()
        .find(|(_, name, _)| *name == long)
        .map(|(_, _, id)| *id)
        .ok_or_else(|| CliError::Usage(format!("unrecognized option '--{long}'")))
}

fn text(value: OsString) -> Result<String> {
    value
        .into_string()
        .map_err(|value| CliError::Invalid(format!("invalid argument: '{}'", value.display())))
}

fn invalid_argument(value: &str) -> CliError {
    CliError::Invalid(format!("invalid argument: '{value}'"))
}

/// Parses an integer as `strtol` does with base 0: decimal, `0x` hexadecimal or `0` octal.
fn parse_integer(value: &str) -> Option<i32> {
    let value = value.trim_start();
    let (is_negative, digits) = match value.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, value.strip_prefix('+').unwrap_or(value)),
    };
    let hexadecimal = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));

    let (radix, digits) = match hexadecimal {
        Some(rest) => (16, rest),
        None if digits.starts_with('0') => (8, digits),
        None => (10, digits),
    };

    if !digits.starts_with(|digit: char| digit.is_digit(radix)) {
        return None;
    }

    let magnitude = i64::from_str_radix(digits, radix).ok()?;
    let signed = if is_negative { -magnitude } else { magnitude };

    i32::try_from(signed).ok()
}

fn integer(value: &str) -> Result<i32> {
    parse_integer(value).ok_or_else(|| invalid_argument(value))
}

fn in_range(value: &str, low: i32, high: i32) -> Result<i32> {
    let number = integer(value)?;

    if !(low..=high).contains(&number) {
        return invalid(format!("value out of range ({low} - {high}): {value}"));
    }

    Ok(number)
}

fn positive_seconds(value: &str) -> Result<f64> {
    let number: f64 = value
        .trim_start()
        .parse()
        .map_err(|_| invalid_argument(value))?;

    if number.is_nan() || number >= f64::from(f32::MAX) {
        return Err(invalid_argument(value));
    }

    if number <= 0.0 {
        return invalid("wait time must be positive");
    }

    Ok(number)
}

fn ttl(value: i32) -> u8 {
    value.clamp(1, MAX_TTL) as u8
}

fn port(value: i32, lowest: i32) -> Result<u16> {
    u16::try_from(value)
        .ok()
        .filter(|_| value >= lowest)
        .ok_or_else(|| CliError::Invalid(format!("Illegal port number: {value}")))
}

pub fn is_valid_size(size: i32) -> bool {
    (MIN_PACKET..=MAX_PACKET).contains(&size.saturating_abs())
}

fn parse_when(value: &str) -> Result<When> {
    match value {
        "auto" => Ok(When::Auto),
        "always" => Ok(When::Always),
        "never" => Ok(When::Never),
        _ => Err(invalid_argument(value)),
    }
}

fn parse_order(order: String) -> Result<String> {
    if order.len() > fields::MAX_FIELDS {
        return invalid(format!("Too many fields: {order}"));
    }

    if let Some(unknown) = order.chars().find(|&key| !fields::is_known_key(key)) {
        return invalid(format!("Unknown field identifier: {unknown}"));
    }

    Ok(order)
}

fn parse_ipinfo(value: &str) -> Result<Vec<u8>> {
    let mut selected = Vec::new();

    for item in value.split(',') {
        if item.is_empty() {
            return invalid(format!("empty ipinfo field in '{value}'"));
        }

        let Some(number) = parse_integer(item) else {
            return invalid(format!("invalid ipinfo field '{item}' in '{value}'"));
        };

        if !(0..=HIGHEST_IPINFO_FIELD).contains(&number) {
            return invalid(format!("ipinfo value {number} out of range (0 - 4)"));
        }

        if selected.len() == MAX_IPINFO_FIELDS {
            return invalid(format!("too many ipinfo fields in '{value}'"));
        }

        selected.push(number as u8);
    }

    Ok(selected)
}

/// Returns thresholds in microseconds.
fn parse_scale(value: &str) -> Result<[i32; SCALE_THRESHOLDS]> {
    let milliseconds = match value {
        "fast" => FAST_SCALE,
        "average" => AVERAGE_SCALE,
        "slow" => SLOW_SCALE,
        _ => parse_thresholds(value)?,
    };

    Ok(milliseconds.map(|threshold| threshold * 1000))
}

fn parse_thresholds(value: &str) -> Result<[i32; SCALE_THRESHOLDS]> {
    let mut thresholds = [0; SCALE_THRESHOLDS];
    let mut parts = value.split(':');
    let mut previous = -1;

    for slot in &mut thresholds {
        let Some(part) = parts.next() else {
            return invalid(format!(
                "scale expects {SCALE_THRESHOLDS} colon-separated thresholds: {value}"
            ));
        };

        let threshold = part
            .parse::<i32>()
            .ok()
            .filter(|threshold| (0..=i32::MAX / 1000).contains(threshold))
            .ok_or_else(|| CliError::Invalid(format!("invalid scale threshold: {value}")))?;

        if threshold <= previous {
            return invalid(format!(
                "scale thresholds must be strictly increasing: {value}"
            ));
        }

        *slot = threshold;
        previous = threshold;
    }

    if parts.next().is_some() {
        return invalid(format!(
            "scale expects {SCALE_THRESHOLDS} thresholds: {value}"
        ));
    }

    Ok(thresholds)
}

fn read_names(filename: &str) -> Result<Vec<String>> {
    let read_error = |error: io::Error| CliError::Invalid(format!("open {filename}: {error}"));

    let bytes = if filename == "-" {
        let mut bytes = Vec::new();
        io::stdin().read_to_end(&mut bytes).map_err(read_error)?;
        bytes
    } else {
        std::fs::read(filename).map_err(read_error)?
    };

    Ok(names_from_text(&String::from_utf8_lossy(&bytes)))
}

fn names_from_text(text: &str) -> Vec<String> {
    // Windows editors often start UTF-8 files with a byte order mark.
    text.trim_start_matches('\u{feff}')
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Splits `host:port` and `[v6]:port`. A bare IPv6 address has several colons and stays whole.
fn split_target_port(name: String) -> Result<Target> {
    let split = match name.strip_prefix('[') {
        Some(rest) => rest.split_once("]:"),
        None => name.split_once(':').filter(|(_, port)| !port.contains(':')),
    };

    let Some((host, port_text)) = split.filter(|(_, port)| !port.is_empty()) else {
        return Ok(Target { name, port: None });
    };

    Ok(Target {
        port: Some(port(integer(port_text)?, 1)?),
        name: host.to_owned(),
    })
}

/// Checks the options for logging and sets what a log implies.
fn finish_log(options: &mut Options) -> Result<()> {
    if options.log.is_none() {
        return if options.background {
            invalid("--background needs a folder for the logs; add --log FOLDER")
        } else {
            Ok(())
        };
    }

    if !matches!(options.mode, Mode::Report | Mode::Json) || options.check {
        return invalid("--log can only be combined with the output modes --report and --json");
    }

    if options.html.is_some() {
        return invalid("--log cannot be combined with --html");
    }

    if !options.cycles_forced {
        options.cycles = LOG_CYCLES;
    }

    if options.cycles < 1 {
        return invalid("--log needs at least one round per record (-c)");
    }

    options.parallel = true;
    Ok(())
}

fn finish(mut options: Options, names: Vec<String>) -> Result<Options> {
    finish_log(&mut options)?;
    let trace = &options.trace;
    let (first, max, due) = (trace.first_ttl, trace.max_ttl, trace.due_ttl);

    if first > max {
        return invalid(format!(
            "firstTTL({first}) cannot be larger than maxTTL({max})."
        ));
    }

    if due > 0 && due < first {
        return invalid(format!(
            "dueTTL({due}) cannot be less than firstTTL({first})."
        ));
    }

    if due > max {
        return invalid(format!(
            "dueTTL({due}) cannot be larger than maxTTL({max})."
        ));
    }

    if options.parallel && matches!(options.mode, Mode::Raw | Mode::Split) {
        return invalid("--parallel cannot be combined with --raw or --split");
    }

    if options.html.is_some() && matches!(options.mode, Mode::Raw | Mode::Split) {
        return invalid("--html cannot be combined with --raw or --split");
    }

    let protocol = trace.protocol;

    if protocol == Protocol::Icmp && trace.port.is_some() {
        return invalid(
            "port number specified (-P) but protocol is ICMP; use -T (TCP) or -u (UDP)",
        );
    }

    let names = if names.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        names
    };

    options.targets = names
        .into_iter()
        .map(|name| match protocol {
            Protocol::Icmp => Ok(Target { name, port: None }),
            Protocol::Udp | Protocol::Tcp => split_target_port(name),
        })
        .collect::<Result<_>>()?;

    let has_port =
        options.trace.port.is_some() || options.targets.iter().any(|target| target.port.is_some());

    if protocol == Protocol::Udp && has_port && options.trace.local_port.is_some() {
        return invalid("-P and -L cannot be combined with -u on Windows");
    }

    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(environment: Option<&str>, line: &str) -> Result<Options> {
        let arguments = line.split(' ').filter(|word| !word.is_empty());

        match parse(environment, arguments.map(OsString::from))? {
            Command::Run(options) => Ok(*options),
            other => panic!("expected options, got {other:?}"),
        }
    }

    fn message(line: &str) -> String {
        parse_words(None, line).unwrap_err().to_string()
    }

    #[test]
    fn last_output_mode_wins() {
        assert_eq!(parse_words(None, "-r -j").unwrap().mode, Mode::Json);
        assert_eq!(parse_words(None, "-j -r").unwrap().mode, Mode::Report);
        assert_eq!(parse_words(None, "-j -w").unwrap().mode, Mode::Report);
    }

    #[test]
    fn check_and_html_replace_only_the_default_mode() {
        assert_eq!(parse_words(None, "--check").unwrap().mode, Mode::Check);
        assert_eq!(parse_words(None, "--check -j").unwrap().mode, Mode::Json);
        assert_eq!(
            parse_words(None, "--html a.html").unwrap().mode,
            Mode::Report
        );
        assert_eq!(
            parse_words(None, "-t --html a.html").unwrap().mode,
            Mode::Live
        );
        assert_eq!(
            message("--parallel -l"),
            "--parallel cannot be combined with --raw or --split"
        );
    }

    #[test]
    fn logs_run_all_targets_in_longer_periods() {
        let options = parse_words(None, "--log logs --log-size 2 --background a b").unwrap();
        assert_eq!(options.mode, Mode::Report);
        assert_eq!((options.cycles, options.log_size), (60, 2_000_000));
        assert!(options.parallel && options.background);

        let options = parse_words(None, "--log logs -j -c 5").unwrap();
        assert_eq!((options.mode, options.cycles), (Mode::Json, 5));

        for line in [
            "--background",
            "--log logs -x",
            "--log logs -t",
            "--log logs --check",
            "--log logs --html a.html",
            "--log logs -c 0",
            "--log logs --log-files 0",
        ] {
            assert!(matches!(parse_words(None, line), Err(CliError::Invalid(_))));
        }

        let arguments = ["--stop", "logs"].map(OsString::from);
        assert!(matches!(
            parse(None, arguments),
            Ok(Command::Stop(folder)) if folder.as_os_str() == "logs"
        ));
    }

    #[test]
    fn negative_values_and_bases_are_accepted() {
        assert_eq!(
            parse_words(None, "-s -100").unwrap().trace.packet_size,
            -100
        );
        assert_eq!(parse_words(None, "-Q 0x10").unwrap().trace.tos, 16);
        assert_eq!(parse_words(None, "-c010").unwrap().cycles, 8);
        assert_eq!(message("-c 09"), "invalid argument: '09'");
        assert_eq!(message("-c 0x"), "invalid argument: '0x'");
        assert_eq!(message("-c 5x"), "invalid argument: '5x'");
        assert_eq!(message("-c 99999999999"), "invalid argument: '99999999999'");
    }

    #[test]
    fn command_line_overrides_environment() {
        let options = parse_words(Some("-4 -c 1"), "-6 host").unwrap();

        assert_eq!(options.family, Some(Family::V6));
        assert_eq!(options.cycles, 1);
        assert_eq!(options.targets[0].name, "host");
    }

    #[test]
    fn environment_quoting() {
        assert_eq!(
            split_words(r#" -I "My Wi-Fi" a\ b 'c"d' "" "#).unwrap(),
            ["-I", "My Wi-Fi", "a b", "c\"d", ""]
        );
        assert_eq!(
            split_words("-I 'open").unwrap_err().to_string(),
            "unterminated quote in MTR_OPTIONS"
        );
    }

    #[test]
    fn conflicting_options_are_rejected() {
        assert_eq!(message("-u -T"), "-u , -T and -S are mutually exclusive");
        assert_eq!(
            message("-u -P 53 -L 40000"),
            "-P and -L cannot be combined with -u on Windows"
        );
        assert_eq!(
            message("-u -L 40000 host:53"),
            "-P and -L cannot be combined with -u on Windows"
        );
        assert!(message("-P 80 host").starts_with("port number specified (-P)"));
        assert_eq!(
            message("-f 9 -m 3"),
            "firstTTL(9) cannot be larger than maxTTL(3)."
        );
    }

    #[test]
    fn unavailable_options_print_usage() {
        for option in ["-g", "-S", "-M 1", "--nonsense", "-c"] {
            assert!(matches!(parse_words(None, option), Err(CliError::Usage(_))));
        }
    }

    #[test]
    fn target_ports_are_split() {
        let options = parse_words(None, "-T [::1]:443 example.com:80 ::1 [::1]").unwrap();
        let targets: Vec<_> = options
            .targets
            .iter()
            .map(|target| (target.name.as_str(), target.port))
            .collect();

        assert_eq!(
            targets,
            [
                ("::1", Some(443)),
                ("example.com", Some(80)),
                ("::1", None),
                ("[::1]", None)
            ]
        );
        assert_eq!(
            parse_words(None, "host:80").unwrap().targets[0].name,
            "host:80"
        );
        assert_eq!(message("-T host:99999"), "Illegal port number: 99999");
    }

    #[test]
    fn scale_presets_and_errors() {
        assert_eq!(parse_scale("fast").unwrap()[8], 80_000);
        assert_eq!(parse_scale("1:2:3:4:5:6:7:8:9").unwrap()[0], 1000);
        assert!(parse_scale("1:2:3").is_err());
        assert!(parse_scale("1:2:3:4:5:6:7:8:9:10").is_err());
        assert!(parse_scale("1:2:2:4:5:6:7:8:9").is_err());
    }

    #[test]
    fn host_files_allow_comments_and_byte_order_mark() {
        assert_eq!(
            names_from_text("\u{feff}one # first\r\n\r\n# none\r\n two\n"),
            ["one", "two"]
        );
    }
}
