"""Small local witnesses. Windows cases launch synthetic Python children only."""

from contextlib import ExitStack, contextmanager
import ctypes
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import windows_pilot_job as launcher


_THIS = Path(__file__).resolve()
_PYTHON = str(Path(sys.executable).resolve())
_ARG = 'fixture space "quote" café 🚀 ' + "\\"
_ROLES = ("root", "child", "grandchild")


def _until(check, seconds=12):
    deadline = time.monotonic() + seconds
    while True:
        result = check()
        if result:
            return result
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Timed out waiting for a synthetic process observation.")
        time.sleep(min(0.025, remaining))


class Fixture:
    def __init__(self, root, token):
        self.root = root
        self.cwd = root / "private cwd"
        self.temp = root / "private temp"
        self.stdout = root / "stdout.txt"
        self.stderr = root / "stderr.txt"
        self.release = root / "release"
        self.cwd.mkdir(parents=True)
        self.temp.mkdir()
        names = {
            "TEMP": str(self.temp), "TMP": str(self.temp), "TMPDIR": str(self.temp),
            "PILOT_FIXTURE_TOKEN": token,
        }
        self.env = {name: value for name, value in os.environ.items() if name.upper() not in names}
        self.env.update(names)
        self.command = [_PYTHON, "-B", str(_THIS), "--fake-worker", str(root), "root", _ARG]

    def prepare(self):
        return launcher.PreparedJob(self.command, self.cwd, self.env, self.stdout, self.stderr)

    def witness(self, role):
        return self.root / f"{role}.json"

    def running(self):
        def read_all():
            if all(self.witness(role).is_file() for role in _ROLES):
                return [json.loads(self.witness(role).read_text(encoding="utf-8")) for role in _ROLES]

        return _until(read_all)


def _fake_worker(root, role, text):
    root = Path(root)
    output = root / f"{role}.json"
    temporary = root / f"{role}.tmp"
    witness = {
        "pid": os.getpid(),
        "cwd": str(Path.cwd()),
        "token": os.environ.get("PILOT_FIXTURE_TOKEN"),
        "temp": os.environ.get("TEMP"),
        "tmp": os.environ.get("TMP"),
        "tmpdir": os.environ.get("TMPDIR"),
        "argument": text,
    }
    if role == "root":
        witness["stdinEof"] = sys.stdin.read() == ""
    print(f"stdout:{role}", flush=True)
    print(f"stderr:{role}", file=sys.stderr, flush=True)
    temporary.write_text(json.dumps(witness), encoding="utf-8")
    temporary.replace(output)

    if role == "grandchild":
        _until((root / "release").is_file, seconds=40)
        return
    next_role = _ROLES[_ROLES.index(role) + 1]
    child = subprocess.Popen([_PYTHON, "-B", str(_THIS), "--fake-worker", str(root), next_role, text])
    try:
        if child.wait(timeout=45) != 0:
            raise RuntimeError("The synthetic descendant failed.")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


def _fake_controller(root):
    fixture = Fixture(Path(root), "controller-will-exit café 🚀")
    with fixture.prepare() as job:
        job.resume()
        fixture.running()
        (fixture.root / "controller-ready").touch()
        _until(fixture.release.is_file, seconds=38)


@contextmanager
def _owned_witness(pid):
    api = launcher._api()
    open_process = api.OpenProcess
    open_process.restype = ctypes.c_void_p
    open_process.argtypes = (ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint32)
    synchronize = 0x00100000
    handle = open_process(synchronize, False, pid)
    launcher._require_success(handle, "OpenProcess(synthetic witness)")
    try:
        yield handle
    finally:
        launcher._close_handle(api, handle)


def _wait_for_witnesses(handles, seconds=8):
    api = launcher._api()
    deadline = time.monotonic() + seconds
    for handle in handles:
        remaining = max(0, math.ceil((deadline - time.monotonic()) * 1000))
        if api.WaitForSingleObject(handle, remaining) != launcher._WAIT_OBJECT_0:
            raise TimeoutError("An observed synthetic descendant did not exit.")


class PortableModelTests(unittest.TestCase):
    def test_x64_structure_layout(self):
        launcher._assert_x64_layout()

    def test_environment_block_order_contents_and_invalid_entries(self):
        def compare(left, right):
            left, right = left.upper(), right.upper()
            return (left > right) - (left < right)

        actual = launcher._environment_text({"z": "end", "A": "🚀=value"}, compare)
        self.assertEqual(actual, "A=🚀=value\0z=end\0\0")
        self.assertEqual(launcher._environment_text({}, compare), "\0\0")
        for invalid in ({"a": "", "A": "second"}, {"A=B": "bad"}, {"A": "\0"}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    launcher._environment_text(invalid, compare)

    def test_expired_cleanup_wait_never_reports_success(self):
        job = launcher.PreparedJob.__new__(launcher.PreparedJob)
        job._closed = False
        job._job = 1
        job._kernel = Mock()
        job._kernel.TerminateJobObject.return_value = True
        job.active_count = Mock(return_value=1)
        job.poll = Mock(return_value=None)
        self.assertFalse(job.stop(0))
        job._kernel.TerminateJobObject.assert_called_once_with(1, 1223)

    @unittest.skipIf(os.name == "nt", "Native setup is exercised separately.")
    def test_non_windows_import_is_inert_and_usage_is_rejected(self):
        with self.assertRaisesRegex(OSError, "requires Windows"):
            launcher.PreparedJob([], Path("."), {}, Path("not-created"), Path("also-not-created"))


@unittest.skipUnless(os.name == "nt", "Native Windows probe requires a Windows runner.")
class WindowsContainmentTests(unittest.TestCase):
    def test_healthy_private_siblings_and_hung_group_stop(self):
        with tempfile.TemporaryDirectory(prefix="pilot-") as directory:
            root = Path(directory).resolve()
            left = Fixture(root / "left", "left café")
            right = Fixture(root / "right", "right 🚀")
            with left.prepare() as hung, right.prepare() as healthy:
                self.assertIsNone(hung.poll())
                self.assertIsNone(healthy.poll())
                self.assertFalse(left.witness("root").exists())
                self.assertFalse(right.witness("root").exists())
                for job in (hung, healthy):
                    self.assertEqual(job.active_count(), 1)
                    self.assertEqual(job.limit_configuration(), {"limitFlags": 0x2008, "activeProcessLimit": 48})
                    self.assertEqual(job.accounting()["terminatedForLimits"], 0)
                    job.resume()
                for fixture, job in ((left, hung), (right, healthy)):
                    observations = fixture.running()
                    self.assertEqual(len({row["pid"] for row in observations}), 3)
                    self.assertEqual(observations[0]["pid"], job.pid)
                    self.assertTrue(observations[0]["stdinEof"])
                    self.assertEqual(job.active_count(), 3)
                    for row in observations:
                        self.assertEqual(Path(row["cwd"]), fixture.cwd)
                        self.assertEqual(row["token"], fixture.env["PILOT_FIXTURE_TOKEN"])
                        self.assertEqual(row["argument"], _ARG)
                        for name in ("temp", "tmp", "tmpdir"):
                            self.assertEqual(Path(row[name]), fixture.temp)

                self.assertTrue(hung.stop(8))
                self.assertEqual(hung.active_count(), 0)
                self.assertEqual(hung.poll(), 1223)
                self.assertEqual(hung.accounting()["totalProcesses"], 3)
                self.assertIsNone(healthy.poll())
                self.assertEqual(healthy.active_count(), 3)
                right.release.touch()
                _until(lambda: healthy.poll() is not None and healthy.active_count() == 0)
                self.assertEqual(healthy.poll(), 0)
                self.assertEqual(healthy.accounting()["totalProcesses"], 3)
                self.assertEqual(healthy.accounting()["terminatedForLimits"], 0)
                for fixture in (left, right):
                    self.assertEqual(fixture.stdout.read_text().splitlines(), [f"stdout:{role}" for role in _ROLES])
                    self.assertEqual(fixture.stderr.read_text().splitlines(), [f"stderr:{role}" for role in _ROLES])

    def test_active_process_limit_rejects_a_real_descendant(self):
        with tempfile.TemporaryDirectory(prefix="pilot-") as directory:
            fixture = Fixture(Path(directory).resolve() / "capacity", "small-capacity witness")
            # Apply the same kernel flag with a small cap for this synthetic test.
            with patch.object(launcher, "ACTIVE_PROCESS_LIMIT", 2):
                with fixture.prepare() as job:
                    self.assertEqual(job.limit_configuration()["activeProcessLimit"], 2)
                    job.resume()
                    _until(lambda: job.poll() is not None and job.active_count() == 0)
                    self.assertNotEqual(job.poll(), 0)
                    self.assertTrue(fixture.witness("root").exists())
                    self.assertTrue(fixture.witness("child").exists())
                    self.assertFalse(fixture.witness("grandchild").exists())

    def test_failed_peer_preparation_aborts_suspended_tree(self):
        with tempfile.TemporaryDirectory(prefix="pilot-") as directory, ExitStack() as observers:
            root = Path(directory).resolve()
            first = Fixture(root / "first", "never runs")
            invalid = Fixture(root / "invalid", "also never runs")
            invalid.command[0] = str(root / "missing.exe")
            with first.prepare() as suspended:
                witness = observers.enter_context(_owned_witness(suspended.pid))
                with self.assertRaises(launcher.Win32CallError) as failure:
                    invalid.prepare()
                self.assertEqual(failure.exception.operation, "CreateProcessW")
                self.assertEqual(failure.exception.winerror, 2)
                self.assertEqual(suspended.active_count(), 1)
                self.assertFalse(first.witness("root").exists())
            _wait_for_witnesses([witness])
            self.assertFalse(first.witness("root").exists())
            self.assertFalse(invalid.witness("root").exists())
            self.assertEqual(first.stdout.read_bytes(), b"")

    def test_invalid_native_job_association_has_no_fallback(self):
        with tempfile.TemporaryDirectory(prefix="pilot-") as directory:
            fixture = Fixture(Path(directory).resolve() / "invalid-job", "never runs")
            original = launcher._attributes

            @contextmanager
            def wrong_object(api, job, streams):
                with original(api, streams[0], streams) as attributes:
                    yield attributes

            with patch.object(launcher, "_attributes", wrong_object):
                with self.assertRaises(launcher.Win32CallError) as failure:
                    fixture.prepare()
            self.assertIn(failure.exception.operation, ("UpdateProcThreadAttribute(JOB_LIST)", "CreateProcessW"))
            self.assertGreater(failure.exception.winerror, 0)
            self.assertFalse(fixture.witness("root").exists())

    def test_abrupt_owner_exit_kills_children_and_grandchildren_only(self):
        with tempfile.TemporaryDirectory(prefix="pilot-") as directory:
            root = Path(directory).resolve()
            sibling = Fixture(root / "sibling", "unrelated healthy job")
            controller_root = root / "abrupt"
            controller_stdout = root / "controller.out"
            controller_stderr = root / "controller.err"
            with sibling.prepare() as healthy, controller_stdout.open("xb") as out, controller_stderr.open("xb") as err:
                healthy.resume()
                sibling.running()
                owner = subprocess.Popen(
                    [_PYTHON, "-B", str(_THIS), "--fake-controller", str(controller_root)],
                    stdout=out,
                    stderr=err,
                )
                try:
                    _until(lambda: (controller_root / "controller-ready").is_file() or owner.poll() is not None)
                    if owner.poll() is not None:
                        self.fail(f"The synthetic controller failed before the ready marker: {owner.returncode}")
                    with ExitStack() as observers:
                        handles = []
                        for role in _ROLES:
                            observation = json.loads((controller_root / f"{role}.json").read_text(encoding="utf-8"))
                            handles.append(observers.enter_context(_owned_witness(observation["pid"])))
                        owner.kill()
                        owner.wait(timeout=5)
                        _wait_for_witnesses(handles)
                    self.assertIsNone(healthy.poll())
                    self.assertEqual(healthy.active_count(), 3)
                    sibling.release.touch()
                    _until(lambda: healthy.poll() is not None and healthy.active_count() == 0)
                    self.assertEqual(healthy.poll(), 0)
                finally:
                    if owner.poll() is None:
                        owner.kill()
                        owner.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--fake-worker":
        _fake_worker(*sys.argv[2:])
    elif len(sys.argv) > 1 and sys.argv[1] == "--fake-controller":
        _fake_controller(sys.argv[2])
    elif sys.argv[1:] == ["--verify-windows"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(WindowsContainmentTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if result.testsRun != 5 or result.skipped or result.expectedFailures or not result.wasSuccessful():
            raise SystemExit("The five native Windows containment controls must all pass.")
        print("PASS five native Windows containment controls")
    else:
        unittest.main()
