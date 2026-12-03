"""Run the adapter's bidirectional interoperability tests against official Go code."""

import json
import shlex
import subprocess
from typing import TYPE_CHECKING

from lifecycle import Cancellation

if TYPE_CHECKING:
    import argparse

TESTS = {
    "client": "tests::interop::rust_client_interoperates_with_official_go_server",
    "server": "tests::interop::official_go_client_interoperates_with_rust_server",
}


class Scenario:
    def __init__(
        self,
        args: argparse.Namespace,
        direction: str,
        cancellation: Cancellation | None = None,
    ):
        self.name = f"anytls-{direction}"
        self.test = TESTS[direction]
        self.engine = shlex.split(args.engine)
        self.image = args.anytls_image
        self.container = f"koto-{args.run_id}-{self.name}"
        self.directory = args.output / self.name
        self.directory.mkdir(parents=True)
        self.cancellation = cancellation or Cancellation()
        metadata = {
            "scenario": self.name,
            "suite": "anytls",
            "direction": direction,
            "container": self.container,
            "image": self.image,
        }
        (self.directory / "scenario.json").write_text(
            json.dumps(metadata, indent=2) + "\n"
        )

    def run(self):
        command = self.engine + [
            "run",
            "--rm",
            "--init",
            "--name",
            self.container,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev",
            self.image,
            self.test,
            "--exact",
            "--nocapture",
        ]
        log_path = self.directory / "runner.log"
        try:
            with log_path.open("w") as log:
                log.write(f"$ {shlex.join(command)}\n")
                log.flush()
                result = self.cancellation.run(
                    command,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=120,
                )
            if result.returncode:
                raise subprocess.CalledProcessError(result.returncode, command)

            # libtest exits successfully even if a stale filter matches no tests.
            if "test result: ok. 1 passed; 0 failed;" not in log_path.read_text():
                raise RuntimeError(f"expected one passing test; see {log_path}")
            print(f"PASS {self.name}", flush=True)
        finally:
            self.cancellation.run(
                self.engine + ["rm", "--force", self.container],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                allow_cancelled=True,
            )
