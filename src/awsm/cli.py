"""awsm: multi-account AWS credentials with cached MFA sessions.

Every account becomes a normal AWS profile whose credentials come from
`credential_process = awsm _creds NAME`. Switching accounts is just
AWS_PROFILE; nothing ever depends on or overwrites [default] unless asked to (`awsm default`).
"""
from __future__ import annotations

import os
import re
import shlex
import sys
from datetime import timedelta
from typing import List, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from awsm import awsfiles, store

app = typer.Typer(
    help="Multi-account AWS credentials with cached MFA sessions.",
    no_args_is_help=False,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    rich_markup_mode="rich",
)
out = Console()               # data (ls, whoami): stdout
err = Console(stderr=True)    # messages and prompts: stderr, so `eval "$(awsm use x)"` is safe

MFA_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):mfa/.+$")
# Env credentials beat AWS_PROFILE in every SDK, so switching must clear them.
ENV_CREDS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
             "AWS_SECURITY_TOKEN", "AWS_CREDENTIAL_EXPIRATION")
UNSET_ENV_CREDS = "unset " + " ".join(ENV_CREDS)

DEFAULT_DURATION = 90 * 60
MIN_DURATION, MAX_DURATION = 900, 36 * 3600  # GetSessionToken limits for IAM users
DURATION_HELP = ("MFA session length, e.g. 8h, 90m, 1h30m or seconds "
                 "(15m-36h, default 1h30m or the one set with `awsm duration`)")
_DURATION_RE = re.compile(r"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s?)?$")


def _parse_duration(value: Optional[str]) -> Optional[int]:
    """Typer callback: '8h' / '90m' / '1h30m' / '3600' -> seconds."""
    if value is None:
        return None
    m = _DURATION_RE.match(value.strip().lower())
    if not value.strip() or not m or not any(m.groups()):
        raise typer.BadParameter("use a form like 8h, 90m, 1h30m or 3600")
    h, mi, se = (int(g or 0) for g in m.groups())
    secs = h * 3600 + mi * 60 + se
    if not MIN_DURATION <= secs <= MAX_DURATION:
        raise typer.BadParameter("must be between 15m and 36h")
    return secs


def _default_duration() -> int:
    """The length `awsm duration` saved, else 1h30m. A value out of range is ignored."""
    saved = store.get_duration()
    if saved is not None and MIN_DURATION <= saved <= MAX_DURATION:
        return saved
    return DEFAULT_DURATION


def _fmt_duration(secs: int) -> str:
    h, m = divmod(secs // 60, 60)
    return f"{h}h{m}m" if h and m else f"{h}h" if h else f"{m}m"


# ---------------------------------------------------------------- helpers

def _fail(msg: str, code: int = 1) -> "typer.Exit":
    err.print(f"[red]✗[/red] {escape(msg)}")
    raise typer.Exit(code)


def _require(name: str) -> dict:
    acc = store.get_account(name)
    if acc is None:
        known = ", ".join(sorted(store.load_accounts())) or "none"
        _fail(f"Unknown account '{name}'. Known: {known}")
    return acc


def _resolve_name(name: Optional[str]) -> str:
    name = name or os.environ.get("AWS_PROFILE") or store.get_current()
    if not name:
        _fail("No account given and no active profile. Usage: awsm <command> NAME")
    return name


def _client(service: str, key_id: str, secret: str, region: str, token: str | None = None):
    """boto3 client with explicit keys only: no profile, no default chain."""
    import boto3

    for var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        os.environ.pop(var, None)
    return boto3.client(
        service,
        aws_access_key_id=key_id,
        aws_secret_access_key=secret,
        aws_session_token=token,
        region_name=region,
    )


def _aws_error(e: Exception) -> str:
    from botocore.exceptions import ClientError

    if isinstance(e, ClientError):
        er = e.response.get("Error", {})
        return f"{er.get('Code')}: {er.get('Message')}"
    return str(e)


def _fmt_left(td: timedelta | None) -> str:
    if td is None:
        return ""
    mins = int(td.total_seconds() // 60)
    return f"{mins // 60}h {mins % 60:02d}m"


# ---------------------------------------------------------------- prompts
#
# Click's prompt()/confirm() write part of the prompt (and, under a test runner,
# the echoed input) to stdout even with err=True. `awsm use` stdout is eval'd by
# the shell, so prompts here only ever touch stderr and stdin.

def _ask(text: str, default: Optional[str] = None, hide: bool = False) -> str:
    suffix = f" [{default}]" if default else ""
    sys.stderr.write(f"{text}{suffix}: ")
    sys.stderr.flush()
    if hide and sys.stdin.isatty():
        import getpass

        value = getpass.getpass("", stream=sys.stderr)
    else:
        line = sys.stdin.readline()
        if not line:  # EOF
            sys.stderr.write("\n")
            raise typer.Abort()
        value = line.rstrip("\r\n")
        if hide:
            sys.stderr.write("\n")
    value = value.strip()
    return value if value or default is None else default


def _confirm(text: str) -> None:
    """Ask a yes/no question (default no); abort unless the answer is yes."""
    if _ask(f"{text} [y/N]").lower() not in ("y", "yes"):
        raise typer.Abort()


def _choose(text: str, count: int) -> int:
    while True:
        v = _ask(text, default="1")
        if v.isdigit() and 1 <= int(v) <= count:
            return int(v)
        err.print(f"[yellow]Enter a number from 1 to {count}[/yellow]")


def _stdout_is_tty() -> bool:
    """True when `awsm use` runs without the shell wrapper (nothing will eval its output)."""
    return sys.stdout.isatty()


def _prompt_code(name: str, skippable: bool = False) -> Optional[str]:
    """Ask for a 6-digit code. With skippable, an empty answer returns None."""
    hint = " (Enter to skip)" if skippable else ""
    while True:
        code = _ask(f"MFA code for {name}{hint}")
        if skippable and not code:
            return None
        if re.fullmatch(r"\d{6}", code):
            return code
        err.print("[yellow]Code must be 6 digits[/yellow]")


def _long_term(name: str) -> tuple[str, str]:
    from awsm import secrets

    key = secrets.get(name)
    if key is None:
        _fail(f"No access key in keychain for '{name}'. Re-add it: awsm add {name}")
    return key


def _do_login(name: str, acc: dict, code: Optional[str], duration: int,
              skippable: bool = False) -> None:
    from botocore.exceptions import BotoCoreError, ClientError

    key_id, secret = _long_term(name)
    code = code or _prompt_code(name, skippable)
    if code is None:
        err.print(f"[dim]{name}: skipped[/dim]")
        return
    sts = _client("sts", key_id, secret, acc["region"])
    try:
        r = sts.get_session_token(
            DurationSeconds=duration, SerialNumber=acc["mfa_arn"], TokenCode=code
        )
    except (ClientError, BotoCoreError) as e:
        _fail(f"{name}: GetSessionToken failed: {_aws_error(e)}")
    c = r["Credentials"]
    store.save_session(
        name,
        {
            "AccessKeyId": c["AccessKeyId"],
            "SecretAccessKey": c["SecretAccessKey"],
            "SessionToken": c["SessionToken"],
            "Expiration": store.fmt_ts(c["Expiration"]),
        },
    )
    err.print(
        f"[green]✓[/green] [bold]{name}[/bold] MFA session valid for "
        f"{_fmt_left(store.remaining(name))}"
    )


def _make_default(name: str, acc: dict, yes: bool) -> None:
    """Point [default] at NAME, confirming before the user's own [default] is stashed."""
    first_time = not awsfiles.default_backup_exists() and awsfiles.get_default() is None
    if first_time and not yes:
        existing = awsfiles.original_default_credentials()
        if existing:
            _confirm(
                f"Your [default] profile currently uses: {', '.join(existing)}.\n"
                "awsm will back it up and replace it (undo with `awsm default --reset`). Continue?"
            )
    awsfiles.set_default(name, acc["region"])
    err.print(f"[green]✓[/green] \\[default] now uses [bold]{name}[/bold]")
    if acc.get("mfa_arn") and not store.load_session(name):
        err.print(f"  No active MFA session yet. Tools outside your shell can't prompt for a code, "
                  f"so run: [cyan]awsm login {name}[/cyan]")


# ---------------------------------------------------------------- commands

@app.command()
def add(
    name: str = typer.Argument(..., help="Profile name, e.g. acme-prod"),
    from_profile: Optional[str] = typer.Option(
        None, "--from-profile", "-f",
        help="Import keys from this profile in ~/.aws/credentials (then remove them from there)",
    ),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    mfa_arn: Optional[str] = typer.Option(None, "--mfa-arn", "-m", help="Auto-detected if omitted"),
    no_mfa: bool = typer.Option(False, "--no-mfa", help="Account does not use MFA"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Don't ask before overwriting"),
):
    """Add an account (keys go to the OS keychain, not to a file)."""
    from botocore.exceptions import BotoCoreError, ClientError

    from awsm import secrets

    if not store.NAME_RE.match(name) or name == "default":
        _fail("Name may only contain letters, digits, '.', '_', '-' and can't be 'default'")

    # Overwrite protection
    state = awsfiles.profile_state(name)
    extra = awsfiles.profile_extra_keys(name)
    if not yes:
        if store.get_account(name):
            _confirm(f"'{name}' already exists in awsm. Replace it?")
        elif state == "foreign" and (from_profile != name or extra):
            detail = f" (it has: {', '.join(extra)})" if extra else ""
            _confirm(
                f"Profile '{name}' already exists in your AWS config{detail} and will be "
                "replaced. Continue?"
            )

    # Keys
    if from_profile:
        keys = awsfiles.read_static_keys(from_profile)
        if keys is None:
            _fail(f"No aws_access_key_id/aws_secret_access_key under [{from_profile}] "
                  f"in {awsfiles.credentials_path()}")
        key_id, secret = keys
        region = region or awsfiles.read_profile_region(from_profile)
    else:
        key_id = _ask("Access key ID")
        secret = _ask("Secret access key", hide=True)
        if not key_id or not secret:
            _fail("Access key ID and secret are required")
    region = region or _ask("Region", default="eu-central-1")

    # Who do these keys belong to?
    try:
        sts = _client("sts", key_id, secret, region)
        ident = sts.get_caller_identity()
    except (ClientError, BotoCoreError) as e:
        _fail(f"Keys rejected by AWS: {_aws_error(e)}")
    account_id, arn = ident["Account"], ident["Arn"]
    err.print(f"[green]✓[/green] Keys belong to [bold]{arn}[/bold]")

    # MFA device
    if no_mfa:
        mfa_arn = None
    elif not mfa_arn:
        mfa_arn = _detect_mfa(key_id, secret, region, arn)
    if mfa_arn:
        m = MFA_ARN_RE.match(mfa_arn)
        if not m:
            _fail(f"Not an MFA ARN: {mfa_arn}")
        if m.group(1) != account_id:
            _fail(
                f"MFA device is in account {m.group(1)} but the keys are in {account_id}. "
                "The MFA device must belong to the same IAM user."
            )

    # Persist
    secrets.put(name, key_id, secret)
    accounts = store.load_accounts()
    accounts[name] = {"account_id": account_id, "arn": arn, "region": region, "mfa_arn": mfa_arn}
    store.save_accounts(accounts)
    store.delete_session(name)
    awsfiles.install_profile(name, region)
    if awsfiles.get_default() == name:
        awsfiles.set_default(name, region)
    if from_profile and from_profile != name:
        awsfiles.remove_static_keys(from_profile)

    err.print(f"[green]✓[/green] Added [bold]{name}[/bold] ({account_id}, {region}, "
              f"{'MFA ' + mfa_arn.split('/')[-1] if mfa_arn else 'no MFA'})")
    if from_profile:
        err.print(f"  Plaintext keys removed from {awsfiles.credentials_path()} "
                  f"(backup: {awsfiles.credentials_path().name}.awsm.bak)")
    if mfa_arn:
        err.print(f"  Next: [cyan]awsm login {name}[/cyan]  or  [cyan]awsm use {name}[/cyan]")


def _detect_mfa(key_id: str, secret: str, region: str, arn: str) -> Optional[str]:
    from botocore.exceptions import BotoCoreError, ClientError

    user = arn.rsplit("/", 1)[-1] if ":user/" in arn else None
    devices: list[str] = []
    if user:
        try:
            iam = _client("iam", key_id, secret, region)
            devices = [d["SerialNumber"] for d in iam.list_mfa_devices(UserName=user)["MFADevices"]]
        except (ClientError, BotoCoreError) as e:
            err.print(f"[yellow]Could not list MFA devices ({escape(_aws_error(e))})[/yellow]")
    if len(devices) == 1:
        err.print(f"[green]✓[/green] Found MFA device {devices[0]}")
        return devices[0]
    if len(devices) > 1:
        for i, d in enumerate(devices, 1):
            err.print(f"  {i}) {d}")
        return devices[_choose("Which MFA device", len(devices)) - 1]
    return _ask("MFA ARN (empty = no MFA)") or None


@app.command()
def login(
    names: Optional[List[str]] = typer.Argument(None, help="Accounts (default: active profile)"),
    code: Optional[str] = typer.Option(None, "--code", "-c", help="MFA code (prompted if omitted)"),
    duration: Optional[str] = typer.Option(
        None, "--duration", "-d", callback=_parse_duration, help=DURATION_HELP + "; implies --force"
    ),
    force: bool = typer.Option(False, "--force", "-f", help="Renew even if the session is still valid"),
):
    """Start an MFA session. Several names = one code prompt per account (Enter skips one)."""
    force = force or duration is not None
    names = names or [_resolve_name(None)]
    if code and len(names) > 1:
        _fail("--code can only be used with a single account")
    accounts = [(name, _require(name)) for name in names]  # catch typos before any prompt
    failed = False
    for name, acc in accounts:
        if not acc.get("mfa_arn"):
            err.print(f"[dim]{name}: no MFA configured, nothing to do[/dim]")
            continue
        if not force and store.load_session(name):
            err.print(f"[green]✓[/green] {name} already has a session "
                      f"({_fmt_left(store.remaining(name))} left, --force to renew)")
            continue
        try:
            _do_login(name, acc, code, duration or _default_duration(), skippable=len(names) > 1)
        except typer.Exit:  # already reported; the other accounts still get their turn
            failed = True
    if failed:
        raise typer.Exit(1)


@app.command()
def use(
    name: str = typer.Argument(..., help="Account to switch to"),
    code: Optional[str] = typer.Option(None, "--code", "-c", help="MFA code if a login is needed"),
    duration: Optional[str] = typer.Option(
        None, "--duration", "-d", callback=_parse_duration,
        help=DURATION_HELP + "; renews a still-valid session",
    ),
    force: bool = typer.Option(False, "--force", "-f", help="Renew the MFA session even if still valid"),
    global_: bool = typer.Option(
        False, "--global", "-g",
        help="Also make NAME the \\[default] profile (for IDEs, GUI apps, cron)",
    ),
):
    """Switch the current shell to NAME (logs in first if the MFA session expired)."""
    acc = _require(name)
    renew = force or duration is not None
    if acc.get("mfa_arn") and (renew or not store.load_session(name)):
        _do_login(name, acc, code, duration or _default_duration())
    if global_:
        _make_default(name, acc, yes=False)
    store.set_current(name)
    if _stdout_is_tty():
        err.print("[yellow]Shell integration is not loaded, so this terminal was not switched.[/yellow]\n"
                  "Add this to ~/.zshrc:  [cyan]eval \"$(awsm shell-init)\"[/cyan]")
    print(UNSET_ENV_CREDS)
    print(f"export AWS_PROFILE={shlex.quote(name)}")
    left = _fmt_left(store.remaining(name)) if acc.get("mfa_arn") else "no MFA"
    err.print(f"[green]✓[/green] [bold]{name}[/bold] ({acc['account_id']}, {acc['region']}, {left})")


@app.command("default")
def default_(
    name: Optional[str] = typer.Argument(None, help="Account to use as \\[default]"),
    reset: bool = typer.Option(False, "--reset", help="Restore your original \\[default] profile"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Don't ask before replacing \\[default]"),
):
    """Point \\[default] at an account, for tools that don't see AWS_PROFILE (IDEs, GUI apps, cron)."""
    if reset:
        if name:
            _fail("--reset doesn't take an account name")
        if awsfiles.reset_default():
            err.print("[green]✓[/green] Original \\[default] profile restored")
        else:
            err.print("[dim]\\[default] isn't managed by awsm, nothing to reset[/dim]")
        return
    if name is None:
        current = awsfiles.get_default()
        if current:
            out.print(current)
        else:
            err.print("[dim]\\[default] isn't managed by awsm. Set it with: awsm default NAME[/dim]")
        return
    _make_default(name, _require(name), yes)


@app.command("duration")
def duration_(
    value: Optional[str] = typer.Argument(None, callback=_parse_duration, help="New default, e.g. 8h, 36h, 1h30m"),
    reset: bool = typer.Option(False, "--reset", help="Go back to 1h30m"),
):
    """Show or set the default MFA session length for login and use."""
    if reset:
        if value:
            _fail("--reset doesn't take a value")
        store.set_duration(None)
        err.print(f"[green]✓[/green] Default session length reset to {_fmt_duration(DEFAULT_DURATION)}")
        return
    if value is None:
        out.print(_fmt_duration(_default_duration()))
        return
    store.set_duration(value)
    err.print(f"[green]✓[/green] New sessions will last {_fmt_duration(value)} "
              "(a session that is still valid keeps its length)")


@app.command()
def off():
    """Unset AWS_PROFILE in the current shell."""
    store.set_current(None)
    print(UNSET_ENV_CREDS)
    print("unset AWS_PROFILE")
    err.print("[green]✓[/green] AWS_PROFILE unset")


@app.command("ls")
def ls():
    """List accounts and their MFA session state."""
    accounts = store.load_accounts()
    if not accounts:
        err.print("No accounts yet. Add one: [cyan]awsm add NAME[/cyan]")
        return
    active = os.environ.get("AWS_PROFILE")
    default_name = awsfiles.get_default()
    t = Table(box=None, header_style="bold", pad_edge=False)
    for col in ("", "NAME", "ACCOUNT", "REGION", "MFA", "SESSION"):
        t.add_column(col)
    for name in sorted(accounts):
        a = accounts[name]
        if a.get("mfa_arn"):
            left = store.remaining(name)
            sess = f"[green]{_fmt_left(left)} left[/green]" if left else "[red]expired[/red]"
            mfa = a["mfa_arn"].split("/")[-1]
        else:
            sess, mfa = "[dim]static key[/dim]", "[dim]-[/dim]"
        mark = "[yellow]*[/yellow]" if name == active else ""
        if name == default_name:
            sess += "  [cyan](default)[/cyan]"
        t.add_row(mark, f"[bold]{name}[/bold]" if mark else name, a["account_id"], a["region"], mfa, sess)
    out.print(t)


@app.command()
def whoami(name: Optional[str] = typer.Argument(None)):
    """Call sts:GetCallerIdentity through the profile (end-to-end check)."""
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    if name:
        _require(name)
        session, label = boto3.Session(profile_name=name), name
    else:
        # Same resolution as the AWS CLI: env creds > AWS_PROFILE > [default]
        if os.environ.get("AWS_ACCESS_KEY_ID"):
            err.print("[yellow]AWS_ACCESS_KEY_ID is set in this shell; it overrides AWS_PROFILE. "
                      "`awsm use NAME` clears it.[/yellow]")
            label = "env"
        else:
            label = os.environ.get("AWS_PROFILE") or "default"
        session = boto3.Session()
    try:
        ident = session.client("sts").get_caller_identity()
    except (ClientError, BotoCoreError) as e:
        _fail(_aws_error(e))
    out.print(f"[bold]{label}[/bold]  {ident['Arn']}")


@app.command()
def logout(
    names: Optional[List[str]] = typer.Argument(None),
    all_: bool = typer.Option(False, "--all", "-a", help="Drop every cached session"),
):
    """Forget cached MFA session(s)."""
    targets = sorted(store.load_accounts()) if all_ else (names or [_resolve_name(None)])
    for n in targets:
        if store.delete_session(n):
            err.print(f"[green]✓[/green] {n} session removed")


@app.command()
def rm(name: str, yes: bool = typer.Option(False, "--yes", "-y")):
    """Remove an account: keychain entry, session and AWS profile."""
    from awsm import secrets

    _require(name)
    if not yes:
        _confirm(f"Remove '{name}' and its keychain entry?")
    secrets.delete(name)
    store.delete_session(name)
    accounts = store.load_accounts()
    accounts.pop(name, None)
    store.save_accounts(accounts)
    if awsfiles.profile_state(name) == "managed":
        awsfiles.uninstall_profile(name)
    if awsfiles.get_default() == name:
        awsfiles.reset_default()
        err.print("[green]✓[/green] It was the \\[default] profile; original \\[default] restored")
    if store.get_current() == name:
        store.set_current(None)
    err.print(f"[green]✓[/green] Removed {name}")
    if os.environ.get("AWS_PROFILE") == name:
        err.print("  This shell still has AWS_PROFILE set to it. Run: [cyan]awsm off[/cyan]")


@app.command()
def rotate(
    name: Optional[str] = typer.Argument(None),
    code: Optional[str] = typer.Option(None, "--code", "-c"),
):
    """Create a new access key, store it, delete the old one."""
    from botocore.exceptions import BotoCoreError, ClientError

    from awsm import secrets

    name = _resolve_name(name)
    acc = _require(name)
    old_id, old_secret = _long_term(name)
    if acc.get("mfa_arn") and not store.load_session(name):
        _do_login(name, acc, code, 3600)
    s = store.load_session(name) if acc.get("mfa_arn") else None
    if s:
        iam = _client("iam", s["AccessKeyId"], s["SecretAccessKey"], acc["region"], s["SessionToken"])
    else:
        iam = _client("iam", old_id, old_secret, acc["region"])
    user = acc["arn"].rsplit("/", 1)[-1]
    try:
        new = iam.create_access_key(UserName=user)["AccessKey"]
    except (ClientError, BotoCoreError) as e:
        _fail(f"CreateAccessKey failed: {_aws_error(e)}")
    secrets.put(name, new["AccessKeyId"], new["SecretAccessKey"])
    err.print(f"[green]✓[/green] New key {new['AccessKeyId']} stored in keychain")
    try:
        iam.delete_access_key(UserName=user, AccessKeyId=old_id)
    except (ClientError, BotoCoreError) as e:
        _fail(f"New key is active, but deleting old key {old_id} failed: {_aws_error(e)}. "
              "Delete it manually.")
    err.print(f"[green]✓[/green] Old key {old_id} deleted")


SHELL_INIT = r'''
# awsm shell integration
awsm() {
  case "$1" in
    use|off)
      local __awsm_a
      for __awsm_a in "$@"; do
        case "$__awsm_a" in -h|--help) command awsm "$@"; return $? ;; esac
      done
      local __awsm_out
      __awsm_out="$(command awsm "$@")" || return $?
      eval "$__awsm_out"
      ;;
    *) command awsm "$@" ;;
  esac
}
# New shells start on the last profile picked with `awsm use`.
if [ -z "$AWS_PROFILE" ] && [ -s "__CURRENT__" ]; then
  export AWS_PROFILE="$(cat "__CURRENT__")"
fi
if [ -n "$ZSH_VERSION" ] && whence compdef >/dev/null 2>&1; then
  _awsm() {
    if (( CURRENT == 2 )); then
      compadd use login logout ls whoami add rm rotate default duration off shell-init
    else
      compadd -- ${(f)"$(command awsm _names 2>/dev/null)"}
    fi
  }
  compdef _awsm awsm
fi
'''


@app.command("shell-init")
def shell_init():
    """Print shell integration. Add to ~/.zshrc:  eval "$(awsm shell-init)" """
    print(SHELL_INIT.replace("__CURRENT__", str(store.CURRENT_FILE)).strip())


@app.command("_names", hidden=True)
def _names():
    print("\n".join(sorted(store.load_accounts())))


def _print_version(value: bool) -> None:
    if value:
        from awsm import __version__

        print(f"awsm {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def _root(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", "-V", callback=_print_version, is_eager=True, help="Show the version and exit."
    ),
):
    if ctx.invoked_subcommand is None:
        ls()
