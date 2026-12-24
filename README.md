# awsm

Switch between AWS accounts without typing an MFA code every time.

Log in to each account once. awsm caches every MFA session separately, so you can jump between accounts until they expire.

## Quick start

```bash
# 1. Install
brew install erendirek/tap/awsm

# 2. Hook it into your shell (put this at the end of ~/.zshrc or ~/.bashrc)
eval "$(awsm shell-init)"

# 3. Add an AWS account under a name of your choice
#    (asks for access key, secret and region, finds your MFA device)
awsm add acme-prod

# 4. Switch to it: asks for the MFA code once
awsm use acme-prod
aws s3 ls
```

MFA sessions last **1.5 hours** by default. Want a full working day? Ask for it when switching: `awsm use acme-prod -d 8h` (anything from `15m` to `36h`).

The name (`acme-prod` here) is just a label you pick for the account. It also becomes the AWS profile name, so `aws --profile acme-prod` works too.

Add more accounts the same way and switch whenever you like:

```console
$ awsm use acme-staging
MFA code for acme-staging: 123456
✓ acme-staging (222222222222, eu-central-1, 1h 29m)

$ awsm use acme-prod                 # no code: the acme-prod session is still valid
✓ acme-prod (111111111111, us-east-1, 1h 12m)

$ awsm
   NAME          ACCOUNT        REGION        MFA    SESSION
*  acme-prod     111111111111   us-east-1     alice  1h 12m left
   acme-staging  222222222222   eu-central-1  alice  1h 29m left
```

## Features

- **One MFA prompt per account per session.** Sessions are cached separately for each account and last 1.5 hours by default. Pass `-d 8h` (up to `36h`) for longer.
- **Works with every AWS tool.** Each account is a standard AWS profile, so the AWS CLI, Terraform, kubectl and any SDK pick up credentials on their own.
- **Leaves your config alone.** awsm never touches `[default]`, SSO or other profiles in `~/.aws/config`, unless you ask it to manage `[default]` with `awsm default`.
- **Keys stay out of plain text.** Long-term access keys live in the OS keychain.
- **Each terminal is independent.** Every terminal can be on a different account.
- **Catches config mistakes early.** awsm checks that the MFA device belongs to the same account as the keys before saving anything.

## How it works

`awsm add` creates a regular profile in `~/.aws/config`:

```ini
[profile acme-prod]
region = us-east-1
credential_process = /home/alice/.local/bin/awsm _creds acme-prod
```

Whenever an AWS tool needs credentials for that profile, it runs `awsm _creds acme-prod`:

```
aws s3 ls  (AWS_PROFILE=acme-prod)
    │
    ▼
AWS CLI ──► awsm _creds acme-prod
               │
               ├─ cached session still valid → returns temporary credentials
               └─ missing or expired         → error: "Run: awsm login acme-prod"
```

- **`awsm login`**: calls `sts:GetSessionToken` with the long-term key from the keychain and your MFA code, then caches the temporary credentials.
- **`awsm use`**: sets `AWS_PROFILE` in the current shell. If the session has expired, it logs you in first.
- **`awsm _creds`**: only reads the cache, never calls the network. It adds roughly 30 ms per AWS call.

## Installation

With [Homebrew](https://brew.sh) (macOS and Linux):

```bash
brew install erendirek/tap/awsm
brew upgrade awsm        # later, to update
```

Or with any Python 3.10+ tool installer:

```bash
uv tool install git+https://github.com/erendirek/awsm
pipx install git+https://github.com/erendirek/awsm
```

Then add the shell integration to the **end** of your `~/.zshrc` or `~/.bashrc`, after `compinit` / oh-my-zsh:

```bash
eval "$(awsm shell-init)"
```

The shell integration does three things:

- **Lets `awsm use` switch your current shell.** A program can't change its parent shell's environment, so `awsm use` and `awsm off` go through a small shell function.
- **Restores your last account in new terminals.** New shells start on the account you last picked with `awsm use`.
- **Adds tab completion** for commands and account names (zsh).

## Adding accounts

### Enter keys interactively

```bash
awsm add acme-prod
# Access key ID: AKIA...
# Secret access key: (hidden)
# Region [eu-central-1]: us-east-1
```

awsm runs these steps:

1. Verifies the keys with `sts:GetCallerIdentity`.
2. Detects your MFA device with `iam:ListMFADevices`. If it can't, it asks for the ARN.
3. Checks that the MFA device and the keys belong to the same account.
4. Stores the keys in the keychain.

### Import an existing profile

If the keys are already in `~/.aws/credentials`:

```bash
awsm add acme-prod --from-profile acme-prod
```

The keys move to the keychain and the plain-text `[acme-prod]` section is removed from `~/.aws/credentials`. It has to go: static keys in that file take precedence over `credential_process`, so the AWS CLI would never call awsm and MFA would be bypassed.

Back up `~/.aws` first if you want an easy way back: `cp -r ~/.aws ~/.aws.backup`.

### More options

```bash
awsm add acme-prod --mfa-arn arn:aws:iam::111111111111:mfa/alice   # set the MFA device explicitly
awsm add acme-sandbox --no-mfa                                      # account without MFA
awsm add acme-prod --region eu-west-1
```

If a profile with the same name already exists in `~/.aws/config` (for example an SSO profile), awsm asks before replacing it.

## Commands

| Command | Description |
|---|---|
| `awsm` / `awsm ls` | List accounts and remaining session time (`*` = active in this shell) |
| `awsm add NAME` | Add an account |
| `awsm use NAME` | Switch this shell to NAME, logging in first if needed. `-g` also makes it the `[default]` profile |
| `awsm login [NAME...]` | Start MFA sessions. With several names, asks for one code per account; press Enter to skip one |
| `awsm off` | Unset `AWS_PROFILE` in this shell |
| `awsm default [NAME]` | Show or set the account behind `[default]`. `--reset` restores your original `[default]` |
| `awsm duration [LENGTH]` | Show or set the default MFA session length (1h30m out of the box). `--reset` goes back to 1h30m |
| `awsm whoami [NAME]` | Show the identity AWS sees (`sts:GetCallerIdentity`) |
| `awsm logout [NAME...]` / `--all` | Drop cached sessions |
| `awsm rotate [NAME]` | Create a new access key, store it, delete the old one |
| `awsm rm NAME` | Remove an account: keychain entry, session and AWS profile |
| `awsm shell-init` | Print the shell integration code |

Commands that take an optional `NAME` default to the active profile.

Common options (every command also takes `-h` / `--help`):

```bash
awsm use acme-prod -c 123456        # pass the MFA code as an argument
awsm use acme-prod -d 8h            # 8 hour session; renews the current one if still valid
awsm login acme-prod -d 36h         # longest allowed session (15m to 36h, default 1h30m)
awsm login acme-prod -f             # renew with the default length even if still valid
```

Durations accept `8h`, `90m`, `1h30m` or plain seconds.

To change the default once instead of passing `-d` every time:

```bash
awsm duration 36h                   # every login and use from now on asks for 36h sessions
awsm duration                       # show the current default
```

The setting lives in `~/.config/awsm/duration`, so it applies in every terminal, including ones opened before the change. `-d` still overrides it for one command.

## Using with other tools

Accounts are plain AWS profiles, so anything that understands profiles works:

```bash
aws s3 ls --profile acme-prod
AWS_PROFILE=acme-staging terraform plan
aws eks update-kubeconfig --name my-cluster --profile acme-prod
```

For a tool that doesn't support `credential_process`, pass credentials to that single command:

```bash
env $(aws configure export-credentials --profile acme-prod --format env-no-export) some-tool
```

Avoid exporting credentials into your shell with `eval`. Environment credentials override `AWS_PROFILE` in every SDK. `awsm use` clears them for you.

### Assuming roles

Put a role profile on top of an awsm account. The MFA session is used as the source, so roles that require MFA work without another prompt:

```ini
# ~/.aws/config
[profile acme-prod-admin]
role_arn = arn:aws:iam::333333333333:role/Admin
source_profile = acme-prod
```

```bash
awsm use acme-prod                       # MFA once
aws s3 ls --profile acme-prod-admin      # assumes the role with the MFA session
```

Don't add `mfa_serial` to the role profile. If you do, the AWS CLI asks for a code again.

### Docker and apps outside your shell

`AWS_PROFILE` only exists in shells where you ran `awsm use`. Two cases need extra setup:

- **Docker containers** can't run awsm, so pass temporary credentials in:
  ```bash
  env $(aws configure export-credentials --profile acme-prod --format env-no-export) \
    docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
    amazon/aws-cli sts get-caller-identity
  ```
- **IDE plugins, GUI apps and cron jobs** don't read your shell. Set the profile name in the tool's own settings, put `AWS_PROFILE=acme-prod` in the job, or make the account your `[default]` profile (below).

### Using an account as the default profile

Tools that don't get `AWS_PROFILE` fall back to `[default]`. awsm can point `[default]` at one of your accounts:

```bash
awsm default acme-prod        # [default] now uses acme-prod
awsm use acme-staging -g      # switch this shell and make it the default in one go
awsm default                  # which account is the default?
awsm default --reset          # put your original [default] back
```

- **Your original `[default]` is kept.** The first time, awsm backs up your existing `[default]` from both `~/.aws/config` and `~/.aws/credentials` (for example an SSO, `aws login` or static key setup) and asks before replacing it. `awsm default --reset` restores it exactly. Settings that don't affect credentials, such as `output`, stay in place.
- **Region follows the account.** Switching the default also updates the default region.
- **Shells are unaffected.** A shell with `AWS_PROFILE` set keeps using that account. New shells still start on your last `awsm use` choice.
- **Removing the account restores the original.** If you `awsm rm` the default account, your original `[default]` comes back automatically.
- **Tools outside your shell can't prompt for MFA.** Run `awsm login` (or `awsm use`) first, and consider a longer session such as `-d 8h` so your IDE doesn't lose access mid-day.

## Files

| Location | Contents |
|---|---|
| OS keychain, service `awsm` | Long-term access key and secret |
| `~/.config/awsm/accounts.json` | Account name, account ID, region, MFA ARN (no secrets) |
| `~/.config/awsm/current` | Last account selected with `awsm use` |
| `~/.config/awsm/default-backup.json` | Your original `[default]` sections while awsm manages `[default]` (mode 0600; may contain the static keys that were there) |
| `~/.cache/awsm/<name>.json` | Cached MFA session (mode 0600) |
| `~/.aws/config` | `[profile <name>]` sections created by awsm |
| `~/.aws/*.awsm.bak` | Copy of the file before awsm's last change |

awsm only edits the profiles it manages. Everything else in `~/.aws` is preserved, except that comments in `~/.aws/config` are dropped when the file is rewritten.

`AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` are respected.

## Security notes

- **Delete the backups after importing.** After `--from-profile`, `~/.aws/credentials.awsm.bak` still holds the old plain-text keys. Delete it once everything works.
- **`awsm rm` also deletes the key from the keychain.** You'll have to enter the key again to re-add the account.
- **Getting a stored key back** (macOS):
  ```bash
  security find-generic-password -s awsm -a acme-prod -w
  ```
- **Cached sessions are short-lived.** Session files are only readable by you and stop working when they expire.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `MFA session for 'x' is missing or expired` | `awsm login x` or `awsm use x` |
| `awsm use` prints `export ...` but nothing changes | The shell integration isn't loaded. Add `eval "$(awsm shell-init)"` to your shell rc file |
| No tab completion in zsh | Move the `eval` line below `compinit` / oh-my-zsh |
| `MFA device is in account A but the keys are in B` | Wrong MFA ARN. Find the right one with `aws iam list-mfa-devices`, then `awsm add x --mfa-arn ...` |
| `MultiFactorAuthentication failed` | Wrong or reused code. Each code works only once, so wait for the next one |
| Commands still hit the old account after `awsm use` | `AWS_ACCESS_KEY_ID` is set in the shell. `awsm use` clears it; `awsm whoami` warns about it |
| Commands run without asking for MFA and get `AccessDenied` | Static keys with the same name are still in `~/.aws/credentials`. Re-add with `awsm add x --from-profile x` |

## Platform support

Developed and tested on macOS with zsh. Keychain access uses [keyring](https://pypi.org/project/keyring/), which also supports Windows Credential Locker and the Linux Secret Service. Linux and Windows should work but are untested. The shell integration supports zsh and bash; fish is not supported yet.

## Development

```bash
git clone https://github.com/erendirek/awsm
cd awsm
uv tool install --editable .     # code changes apply without reinstalling
uv run --group dev pytest        # run the test suite
```

The tests run in a throwaway HOME with an in-memory keyring and fake AWS clients, so they never touch your real keychain, `~/.aws` or the network. Shell and AWS CLI integration tests run against real zsh, bash and `aws` when they are installed and are skipped otherwise.

```
src/awsm/
├── entry.py      entry point; serves `_creds` without importing typer/boto3
├── cli.py        commands (Typer + Rich)
├── creds.py      credential_process handler
├── store.py      account metadata, session cache (stdlib only)
├── secrets.py    keychain access (keyring)
└── awsfiles.py   targeted edits to ~/.aws/config and ~/.aws/credentials
tests/            pytest suite (unit, CLI, real shell and AWS CLI integration)
```

### Releasing

1. Bump `version` in `pyproject.toml` and `src/awsm/__init__.py`, run the tests, commit.
2. Tag and push: `git tag -a vX.Y.Z -m "awsm X.Y.Z" && git push origin main vX.Y.Z`
3. Build the wheel and attach it to a GitHub release:
   ```bash
   uv build --wheel
   gh release create vX.Y.Z dist/awsm-X.Y.Z-py3-none-any.whl --title "awsm X.Y.Z"
   ```
4. Regenerate the Homebrew formula and push the tap:
   ```bash
   uv run --with packaging python scripts/brew_formula.py > "$(brew --repository erendirek/tap)/Formula/awsm.rb"
   brew audit --strict erendirek/tap/awsm && brew reinstall erendirek/tap/awsm && brew test erendirek/tap/awsm
   git -C "$(brew --repository erendirek/tap)" commit -am "awsm X.Y.Z" && git -C "$(brew --repository erendirek/tap)" push
   ```

The formula installs prebuilt wheels, so every runtime dependency must ship a pure-Python (`py3-none-any`) wheel. The script stops if one doesn't.

## License

[MIT](LICENSE)
