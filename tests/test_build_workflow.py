"""Run with: python3 -m unittest discover -s tests -v.

Install tests/requirements.txt first. Android integration tests additionally use
ANDROID_SDK_ROOT (or ANDROID_HOME), Java, openssl, and Python 3 on PATH.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

import yaml


WORKFLOW = yaml.safe_load(
    (Path(__file__).resolve().parents[1] / ".github/workflows/build.yml").read_text()
)


def step(job, name):
    return next(s for s in WORKFLOW["jobs"][job]["steps"] if s.get("name") == name)


def run_shell(script, cwd, env):
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
        cwd=cwd, env=env, text=True, capture_output=True, timeout=90,
    )


class RustRetryTests(unittest.TestCase):
    def run_retry(self, failures):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                       GITHUB_ENV=str(root / "github-env"),
                       ATTEMPTS=str(root / "attempts"), FAILURES=str(failures))
            scripts = {
                "rustup": '''#!/bin/bash
if [ "$1" = toolchain ]; then
  count=0
  if [ -f "$ATTEMPTS" ]; then count=$(cat "$ATTEMPTS"); fi
  count=$((count + 1))
  echo "$count" > "$ATTEMPTS"
  if [ "$count" -le "$FAILURES" ]; then
    echo 'dns error: failed to lookup address information' >&2
    exit 1
  fi
fi
''',
                "sleep": "#!/bin/bash\nexit 0\n",
                "rustc": "#!/bin/bash\nexit 0\n",
                "cargo": "#!/bin/bash\nexit 0\n",
            }
            for name, contents in scripts.items():
                executable = root / name
                executable.write_text(contents)
                executable.chmod(0o755)
            result = run_shell(
                step("build-macos-intel", "Retry Rust setup after network failure")["run"],
                root, env,
            )
            return result, int((root / "attempts").read_text()), (
                (root / "github-env").read_text() if (root / "github-env").exists() else ""
            )

    def test_recovers_after_dns_failure(self):
        result, attempts, exports = self.run_retry(1)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(attempts, 2)
        self.assertIn("CARGO_INCREMENTAL=0", exports)

    def test_persistent_failure_stops_job(self):
        result, attempts, exports = self.run_retry(10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(attempts, 3)
        self.assertEqual(exports, "")

    def test_all_platforms_gate_retry_on_setup_failure(self):
        expected = step("build-macos-intel", "Retry Rust setup after network failure")["run"]
        for job in ("build-macos", "build-macos-intel", "build-windows", "build-android"):
            with self.subTest(job=job):
                setup = step(job, "Setup Rust")
                retry = step(job, "Retry Rust setup after network failure")
                self.assertTrue(setup["continue-on-error"])
                self.assertEqual(setup["id"], "setup_rust")
                self.assertEqual(retry["if"], "steps.setup_rust.outcome == 'failure'")
                self.assertFalse(retry.get("continue-on-error", False))
                self.assertEqual(retry["run"], expected)


class AndroidSigningOutputTests(unittest.TestCase):
    fingerprint = hashlib.sha256(b"panghu signing certificate").hexdigest()

    def verify_output(self, certificates, *, signers=1, verify_exit=0):
        """Exercise the workflow against old/new apksigner output formats."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "build/app/outputs/flutter-apk/app-release.apk"
            apk.parent.mkdir(parents=True)
            apk.write_bytes(b"original APK")
            log = root / "verify-output"
            log.write_text("\n".join([
                "Verifies",
                "Verified using v1 scheme (JAR signing): true",
                "Verified using v2 scheme (APK Signature Scheme v2): true",
                "Verified using v3 scheme (APK Signature Scheme v3): true",
                "Verified using v3.1 scheme (APK Signature Scheme v3.1): false",
                "Verified using v3.2 scheme (APK Signature Scheme v3.2): false",
                f"Number of signers: {signers}",
                *certificates,
                "WARNING: META-INF/panghu.version not protected by signature.",
                "",
            ]))
            signer = root / "sdk/build-tools/36.0.0/apksigner"
            signer.parent.mkdir(parents=True)
            signer.write_text('''#!/bin/bash
case "$1" in
  sign)
    while [ "$#" -gt 0 ]; do
      if [ "$1" = --out ]; then
        printf 'signed APK' > "$2"
        exit 0
      fi
      shift
    done
    exit 1
    ;;
  verify)
    cat "$VERIFY_OUTPUT"
    exit "$VERIFY_EXIT"
    ;;
  *) exit 1 ;;
esac
''')
            signer.chmod(0o755)
            env = dict(os.environ, ANDROID_SDK_ROOT=str(root / "sdk"),
                       RUNNER_TEMP=str(root), SIGNING_PASSWORD="panghu-test-password",
                       EXPECTED_CERT_SHA256=self.fingerprint,
                       VERIFY_OUTPUT=str(log), VERIFY_EXIT=str(verify_exit))
            result = run_shell(step("build-android", "Sign and verify APK")["run"], root, env)
            return result, apk.read_bytes()

    def test_accepts_legacy_and_versioned_signer_labels(self):
        for label in ("Signer #1", "V3.0 Signer:", "V3.1 Signer:", "V3.2 Signer:"):
            with self.subTest(label=label):
                result, apk = self.verify_output([
                    f"{label} certificate SHA-256 digest: {self.fingerprint}",
                ])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(apk, b"signed APK")

    def test_accepts_same_certificate_reported_for_multiple_schemes(self):
        result, apk = self.verify_output([
            f"{label} certificate SHA-256 digest: {self.fingerprint}"
            for label in ("V3.0 Signer:", "V3.1 Signer:")
        ])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(apk, b"signed APK")

    def test_rejects_missing_mismatched_or_mixed_certificates(self):
        valid = f"V3.0 Signer: certificate SHA-256 digest: {self.fingerprint}"
        wrong = f"V3.1 Signer: certificate SHA-256 digest: {'0' * 64}"
        for certificates in ([], [wrong], [valid, wrong]):
            with self.subTest(certificates=certificates):
                result, apk = self.verify_output(certificates)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("does not match", result.stdout)
                self.assertEqual(apk, b"original APK")

    def test_rejects_multiple_signers_even_with_the_expected_fingerprint(self):
        result, apk = self.verify_output([
            f"Signer #1 certificate SHA-256 digest: {self.fingerprint}",
            f"Signer #2 certificate SHA-256 digest: {self.fingerprint}",
        ], signers=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(apk, b"original APK")

    def test_verifier_failure_prevents_replacement(self):
        result, apk = self.verify_output([
            f"Signer #1 certificate SHA-256 digest: {self.fingerprint}",
        ], verify_exit=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(apk, b"original APK")


class AndroidSigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sdk_path = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
        if not sdk_path:
            raise unittest.SkipTest("Set ANDROID_SDK_ROOT to run real APK signing tests")
        cls.sdk = Path(sdk_path)
        versions = sorted(cls.sdk.glob("build-tools/*/apksigner"),
                          key=lambda p: tuple(int(n) for n in p.parent.name.split(".")))
        if not versions:
            raise unittest.SkipTest("Android build-tools are not installed")
        cls.apksigner = versions[-1]
        cls.aapt2 = cls.apksigner.with_name("aapt2")
        cls.android_jar = max(cls.sdk.glob("platforms/android-*/android.jar"),
                              key=lambda p: int(p.parent.name.split("-")[-1]))
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        (cls.root / "android/app").mkdir(parents=True)
        cls.env = dict(os.environ, BRAND_PACKAGE_ID="com.panghu.app", BRAND_APP_NAME="panghu",
                       SIGNING_SALT="panghu-test-only-salt", SIGNING_PASSWORD="panghu123456",
                       GITHUB_OUTPUT=str(cls.root / "github-output"),
                       ANDROID_SDK_ROOT=str(cls.sdk), RUNNER_TEMP=str(cls.root))
        generated = run_shell(step("build-android", "Setup Android signing")["run"], cls.root, cls.env)
        if generated.returncode:
            raise RuntimeError(generated.stdout + generated.stderr)
        cls.fingerprint = (cls.root / "github-output").read_text().strip().split("=", 1)[1]
        cls.env["EXPECTED_CERT_SHA256"] = cls.fingerprint
        manifest = cls.root / "AndroidManifest.xml"
        manifest.write_text('''<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.panghu.app" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36" />
  <application android:label="panghu" android:hasCode="false" />
</manifest>''')
        cls.unsigned = cls.root / "unsigned.apk"
        subprocess.run([str(cls.aapt2), "link", "--manifest", str(manifest),
                        "-I", str(cls.android_jar), "-o", str(cls.unsigned)], check=True,
                       capture_output=True)
        cls.v2_apk = cls.root / "v2-only.apk"
        subprocess.run([str(cls.apksigner), "sign", "--ks", "android/app/keystore.jks",
                        "--ks-type", "PKCS12", "--ks-key-alias", "release",
                        "--ks-pass", "env:SIGNING_PASSWORD", "--v1-signing-enabled", "false",
                        "--v2-signing-enabled", "true", "--v3-signing-enabled", "false",
                        "--v4-signing-enabled", "false", "--out", str(cls.v2_apk), str(cls.unsigned)],
                       cwd=cls.root, env=cls.env, check=True, capture_output=True)

    def setUp(self):
        self.apk = self.root / "build/app/outputs/flutter-apk/app-release.apk"
        self.apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.v2_apk, self.apk)

    def sign(self, **overrides):
        return run_shell(step("build-android", "Sign and verify APK")["run"],
                         self.root, dict(self.env, **overrides))

    def test_adds_v1_v2_v3_without_changing_certificate(self):
        before = subprocess.run([str(self.apksigner), "verify", "--verbose", "--print-certs",
                                 str(self.apk)], text=True, capture_output=True, check=True).stdout
        self.assertIn("Verified using v1 scheme (JAR signing): false", before)
        self.assertIn(self.fingerprint, before)
        result = self.sign()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(self.fingerprint, result.stdout)
        with zipfile.ZipFile(self.apk) as archive:
            self.assertIn("META-INF/MANIFEST.MF", archive.namelist())
            self.assertTrue(any(name.endswith(".RSA") for name in archive.namelist()))
        # 强制走旧版 JAR 验签路径，确认 V1 实际有效。
        checked = subprocess.run([str(self.apksigner), "verify", "--min-sdk-version", "23",
                                  "--max-sdk-version", "23", str(self.apk)], capture_output=True)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_certificate_mismatch_prevents_replacement(self):
        original = hashlib.sha256(self.apk.read_bytes()).digest()
        result = self.sign(EXPECTED_CERT_SHA256="0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match", result.stdout)
        self.assertEqual(hashlib.sha256(self.apk.read_bytes()).digest(), original)

    def test_v2_only_output_is_rejected(self):
        script = step("build-android", "Sign and verify APK")["run"].replace(
            "--v1-signing-enabled true", "--v1-signing-enabled false",
        )
        original = hashlib.sha256(self.apk.read_bytes()).digest()
        result = run_shell(script, self.root, self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(hashlib.sha256(self.apk.read_bytes()).digest(), original)

    def test_missing_fingerprint_stops_signing(self):
        result = self.sign(EXPECTED_CERT_SHA256="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing or invalid", result.stdout)

    def test_invalid_apk_stops_signing(self):
        self.apk.write_bytes(b"invalid apk")
        self.assertNotEqual(self.sign().returncode, 0)

    def test_existing_brand_certificate_is_reproducible(self):
        # 使用修复前脚本对上述 panghu 测试参数生成的证书指纹。
        self.assertEqual(
            self.fingerprint,
            "fd71d2276077ba61dd3a1fc2fbb01b976511b7603c5a3465269fbe3dd010a422",
        )
        result = run_shell(step("build-android", "Setup Android signing")["run"], self.root, self.env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(self.fingerprint, result.stdout)

    def test_verification_runs_before_upload(self):
        names = [s.get("name") for s in WORKFLOW["jobs"]["build-android"]["steps"]]
        self.assertLess(names.index("Build APK"), names.index("Sign and verify APK"))
        self.assertLess(names.index("Sign and verify APK"), names.index("Rename APK and get info"))
        self.assertLess(names.index("Rename APK and get info"), names.index("Upload artifact"))


if __name__ == "__main__":
    unittest.main()


class BuildSelectionTests(unittest.TestCase):
    def test_both_macos_jobs_use_the_same_system_selection(self):
        jobs = WORKFLOW['jobs']
        for system in ('android', 'macos', 'windows'):
            condition = jobs['build-' + system]['if']
            self.assertIn("github.event.inputs.platform == 'all'", condition)
            self.assertIn("contains(format(',{0},', github.event.inputs.platform), '," + system + ",')", condition)
        self.assertEqual(jobs['build-macos-intel']['if'], jobs['build-macos']['if'])
        self.assertIn('always()', jobs['callback']['if'])

    def test_download_includes_artifacts_from_the_same_run(self):
        job = WORKFLOW['jobs']['callback']
        self.assertEqual(job['permissions']['actions'], 'read')
        download = step('callback', 'Download all artifacts')['with']
        self.assertEqual(download['github-token'], '${{ github.token }}')
        self.assertEqual(download['run-id'], '${{ github.run_id }}')

    packages = [
        ('android', 'panghu-android.apk', 'android', 'android', 'panghu.apk'),
        ('macos', 'panghu-macos-arm64.dmg', 'macos', 'macos-arm64', 'panghu-macOS-arm64.dmg'),
        ('macos', 'panghu-macos-intel.dmg', 'macos-intel', 'macos-amd64', 'panghu-macOS-intel.dmg'),
        ('windows', 'panghu-windows-setup.exe', 'windows-exe', 'windows-exe', 'panghu-Setup.exe'),
    ]

    def run_callback(self, missing=None, **overrides):
        if not shutil.which('jq'):
            self.skipTest('jq is required for the callback script')
        script = step('callback', 'Upload to R2 and callback')['run']
        mocks = """
aws() { echo "$4" >> uploads; [[ -z "${UPLOAD_ERROR:-}" ]]; }
curl() {
  printf '%s' "${!#}" > callback.json
  for arg in "$@"; do
    if [[ "$arg" == 'X-Hub-Signature-256: '* ]]; then printf '%s' "$arg" > signature; fi
  done
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = dict(os.environ, BUILD_ID='panghu', R2_BUCKET='panghu', WEBHOOK_SECRET='panghu-test',
                       R2_ENDPOINT='https://panghu.example', CALLBACK_URL='https://panghu.example/github-webhook',
                       GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='1', PLATFORM='all', DOWNLOAD_RESULT='success',
                       APP_NAME='panghu', DISPLAY_NAME='panghu', ANDROID_RESULT='success', MACOS_RESULT='success',
                       MACOS_INTEL_RESULT='success', WINDOWS_RESULT='success')
            env.update(overrides)
            # Even unselected packages exist, to catch accidental uploads.
            for _, source, folder, target, _ in self.packages:
                if target == missing:
                    continue
                package = root / f'artifacts/{folder}-build' / source
                package.parent.mkdir(parents=True)
                package.write_bytes(b'OK')
            (root / 'uploads').write_text('')
            result = run_shell(mocks + script, root, env)
            self.assertTrue((root / 'callback.json').exists(), result.stdout + result.stderr)
            body = (root / 'callback.json').read_bytes()
            sig = hmac.new(b'panghu-test', body, hashlib.sha256).hexdigest()
            self.assertEqual((root / 'signature').read_text(), 'X-Hub-Signature-256: sha256=' + sig)
            payload = json.loads(body)['client_payload']
            self.assertEqual(payload['workflow_run_id'], '123')
            self.assertEqual(payload['run_attempt'], int(env['GITHUB_RUN_ATTEMPT']))
            return result.returncode, payload, (root / 'uploads').read_text().splitlines()

    def test_uploads_and_callback_match_each_system_combination(self):
        for selection in ('android', 'macos', 'windows', 'android,macos', 'android,windows', 'macos,windows', 'all'):
            with self.subTest(selection=selection):
                code, payload, uploads = self.run_callback(PLATFORM=selection)
                self.assertEqual(code, 0)
                expected = [
                    {'platform': target, 'file_key': f'panghu/{folder}/{name}', 'file_size': 2}
                    for system, _, folder, target, name in self.packages
                    if selection == 'all' or system in selection.split(',')
                ]
                self.assertCountEqual(uploads, ['s3://panghu/' + item['file_key'] for item in expected])
                self.assertEqual(payload['status'], 'success')
                self.assertCountEqual(payload['artifacts'], expected)

    def test_abandoned_job_requests_verification_without_partial_upload(self):
        for result in ('abandoned', 'cancelled', 'failure'):
            code, payload, uploads = self.run_callback(MACOS_RESULT=result, DOWNLOAD_RESULT='skipped')
            self.assertEqual(code, 0)
            self.assertEqual(uploads, [])
            self.assertEqual(payload['status'], 'failed')
            self.assertIn(result, payload['error_message'])
            self.assertIs(payload['check_runner'], True)
            self.assertNotIn('artifacts', payload)

    def test_retry_uses_previous_artifacts_without_previous_outputs(self):
        code, payload, uploads = self.run_callback(GITHUB_RUN_ATTEMPT='2', MACOS_INTEL_RESULT='skipped',
                                                   ANDROID_RESULT='', WINDOWS_RESULT='')
        self.assertEqual(code, 0)
        self.assertEqual(payload['status'], 'success')
        self.assertEqual(len(uploads), 4)
        self.assertCountEqual([item['platform'] for item in payload['artifacts']], [p[3] for p in self.packages])

    def test_missing_file_or_transfer_error_is_not_a_runner_failure(self):
        for args in [dict(missing='macos-amd64'), dict(UPLOAD_ERROR='1'), dict(DOWNLOAD_RESULT='failure')]:
            with self.subTest(args=args):
                code, payload, uploads = self.run_callback(GITHUB_RUN_ATTEMPT='2', **args)
                self.assertNotEqual(code, 0)
                self.assertEqual(payload['status'], 'failed')
                self.assertIs(payload['check_runner'], False)
                self.assertNotIn('artifacts', payload)
                if 'UPLOAD_ERROR' not in args:
                    self.assertEqual(uploads, [])


class WindowsFlutterSetupTests(unittest.TestCase):
    def test_only_the_inno_installer_is_packaged_and_uploaded(self):
        job = WORKFLOW['jobs']['build-windows']
        self.assertEqual(set(job['outputs']), {'exe_file_name', 'exe_file_size'})
        self.assertNotIn('Compress-Archive', str(job))
        self.assertNotIn('windows.zip', str(job))
        self.assertIn('build_inno_setup.dart', step('build-windows', 'Build Inno Setup EXE')['run'])
        uploads = [s['with'] for s in job['steps'] if s.get('uses', '').startswith('actions/upload-artifact@')]
        self.assertEqual([u['name'] for u in uploads], ['windows-exe-build'])
        self.assertEqual(uploads[0]['path'], job['outputs']['exe_file_name'])

    def test_unzip_is_installed_before_flutter_setup(self):
        names = [s.get("name") for s in WORKFLOW["jobs"]["build-windows"]["steps"]]
        self.assertLess(names.index("Install unzip (Windows)"), names.index("Setup Flutter (Windows)"))
        install = step("build-windows", "Install unzip (Windows)")
        self.assertEqual(install["shell"], "pwsh")
        self.assertIn("choco install unzip", install["run"])
        self.assertTrue(install["run"].rstrip().endswith("exit 1"))


class MacOSNetworkRetryTests(unittest.TestCase):
    def run_step(self, job, name, command, failures):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                       ATTEMPTS=str(root / "attempts"), FAILURES=str(failures))
            scripts = {
                command: '''#!/bin/bash
count=0
if [ -f "$ATTEMPTS" ]; then count=$(cat "$ATTEMPTS"); fi
count=$((count + 1))
echo "$count" > "$ATTEMPTS"
if [ "$count" -le "$FAILURES" ]; then
  echo 'getaddrinfo ENOTFOUND' >&2
  exit 1
fi
''',
                "sleep": "#!/bin/bash\nexit 0\n",
            }
            for script_name, contents in scripts.items():
                executable = root / script_name
                executable.write_text(contents)
                executable.chmod(0o755)
            result = run_shell(step(job, name)["run"], root, env)
            return result, int((root / "attempts").read_text())

    def test_steps_retry_and_stop_after_persistent_failure(self):
        cases = [("Install appdmg", "npm"), ("Install CocoaPods dependencies", "flutter")]
        for job in ("build-macos", "build-macos-intel"):
            for name, command in cases:
                with self.subTest(job=job, step=name):
                    result, attempts = self.run_step(job, name, command, 2)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(attempts, 3)
                    result, attempts = self.run_step(job, name, command, 10)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(attempts, 4)

    def test_pods_are_installed_before_build(self):
        for job in ("build-macos", "build-macos-intel"):
            with self.subTest(job=job):
                names = [s.get("name") for s in WORKFLOW["jobs"][job]["steps"]]
                self.assertEqual(
                    names.index("Install CocoaPods dependencies") + 1,
                    names.index("Build macOS"),
                )
