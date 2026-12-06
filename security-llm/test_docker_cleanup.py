
import asyncio
import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from inspect_ai import Task, eval
from inspect_ai.dataset import Sample
from inspect_ai.solver import solver
from inspect_ai.util import sandbox


COMPOSE_FILE = (
    Path(__file__).resolve().parent / "compose.yaml"
)


def get_container_ids():
    result = subprocess.run(
        [
            "docker",
            "ps",
            "-aq",
            "--no-trunc",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )

    return set(result.stdout.splitlines())


@solver
def intentional_failure(observations):

    async def solve(state, generate):

        result = await sandbox().exec(
            ["python", "-c", "print('SANDBOX_READY')"],
            timeout=10,
        )

        if not result.success:
            raise RuntimeError("Sandbox probe failed.")

        if "SANDBOX_READY" not in result.stdout:
            raise RuntimeError("Sandbox was not verified.")

        observations["sandbox_ready"] = True
        observations["containers"] = get_container_ids()

        raise RuntimeError(
            "Intentional sandbox execution failure."
        )

    return solve


@solver
def intentional_timeout(observations):

    async def solve(state, generate):

        result = await sandbox().exec(
            ["python", "-c", "print('SANDBOX_READY')"],
            timeout=10,
        )

        if not result.success:
            raise RuntimeError("Sandbox probe failed.")

        if "SANDBOX_READY" not in result.stdout:
            raise RuntimeError("Sandbox was not verified.")

        observations["sandbox_ready"] = True
        observations["containers"] = get_container_ids()

        # Exceeds the evaluation's sample time limit.
        await asyncio.sleep(120)

        observations["sleep_completed"] = True

        return state

    return solve


class TestDockerCleanup(unittest.TestCase):

    def run_cleanup_test(
        self,
        solver_factory,
        time_limit,
        expect_timeout=False,
    ):

        baseline = get_container_ids()

        observations = {
            "sandbox_ready": False,
            "containers": set(),
            "sleep_completed": False,
        }

        task = Task(
            dataset=[
                Sample(
                    input="Docker cleanup verification",
                    target="",
                )
            ],
            solver=solver_factory(observations),
            sandbox=("docker", str(COMPOSE_FILE)),
        )

        print("\nBaseline containers:", len(baseline))

        with TemporaryDirectory() as log_dir:

            try:

                logs = eval(
                    task,
                    model="mockllm/model",
                    epochs=1,
                    display="none",
                    log_dir=log_dir,
                    sandbox_cleanup=True,
                    max_retries=0,
                    retry_on_error=0,
                    max_samples=1,
                    max_connections=1,
                    time_limit=time_limit,
                    fail_on_error=True,
                )

            finally:

                after = get_container_ids()

                created = (
                    observations["containers"] - baseline
                )

                remaining = after - baseline
                missing = baseline - after

                print(
                    "Sandbox verified:",
                    observations["sandbox_ready"],
                )

                print(
                    "New containers observed:",
                    len(created),
                )

                print(
                    "Remaining new containers:",
                    sorted(remaining),
                )

                print(
                    "Missing baseline containers:",
                    sorted(missing),
                )

            self.assertTrue(
                observations["sandbox_ready"],
                "Sandbox was not successfully started.",
            )

            self.assertTrue(
                created,
                "No new Docker container was observed.",
            )

            self.assertFalse(
                remaining,
                "New Docker containers were left behind.",
            )

            self.assertFalse(
                missing,
                "Existing containers were removed.",
            )

            self.assertTrue(logs)

            log = logs[0]

            print("Evaluation status:", log.status)

            error_details = str(
                getattr(log, "error", None)
            )

            for sample in log.samples or []:

                error_details += " " + str(
                    getattr(sample, "error", None)
                )

                error_details += " " + str(
                    getattr(sample, "limit", None)
                )

            print("Evaluation details:", error_details)

            if expect_timeout:

                self.assertFalse(
                    observations["sleep_completed"]
                )

                self.assertTrue(
                    any(
                        marker in error_details.lower()
                        for marker in (
                            "time",
                            "timeout",
                            "limit",
                        )
                    ),
                    "Expected timeout evidence was missing.",
                )

            else:

                self.assertEqual(log.status, "error")

                self.assertIn(
                    "Intentional sandbox execution failure",
                    error_details,
                )

            print("Docker cleanup verified.")

    def test_cleanup_after_execution_failure(self):

        self.run_cleanup_test(
            intentional_failure,
            time_limit=60,
        )

    def test_cleanup_after_execution_timeout(self):

        self.run_cleanup_test(
            intentional_timeout,
            time_limit=15,
            expect_timeout=True,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
