"""Entry point.

`awsm _creds NAME` is called by the AWS SDK/CLI on *every* API call via
credential_process, so it is dispatched before importing typer/boto3.
"""
import sys


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "_creds":
        from awsm.creds import emit

        sys.exit(emit(sys.argv[2]))
    from awsm.cli import app

    app()
