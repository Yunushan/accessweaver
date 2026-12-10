import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from verify_macos_desktop_provenance import subjects,verification_command,verify,check_rejections,validate_lifecycle_attempt,WORKFLOW,PROVENANCE_BUNDLE

COMMIT="a"*40
REF="refs/heads/main"

class DesktopProvenanceContracts(unittest.TestCase):
    def fixture(self,root):
        for name in set(subjects("amd64"))|{PROVENANCE_BUNDLE}:(root/name).write_bytes(b"not parsed before authentication")
    def test_known_subjects_and_source_workflow_are_independent_inputs(self):
        self.assertEqual(len(subjects("amd64")),61)
        command=verification_command(Path("p.pkg"),Path("bundle"),COMMIT,REF,"trusted-gh")
        for flag,value in {"--signer-workflow":WORKFLOW,"--repo":"Yunushan/accessweaver","--source-digest":COMMIT,"--signer-digest":COMMIT,"--source-ref":REF,"--cert-oidc-issuer":"https://token.actions.githubusercontent.com","--predicate-type":"https://slsa.dev/provenance/v1"}.items():self.assertEqual(command[command.index(flag)+1],value)
        self.assertIn("--deny-self-hosted-runners",command)
        with self.assertRaises(ValueError):subjects("x86")
    def test_every_subject_authenticates_before_parsing_in_a_private_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);self.fixture(root);authenticated=[]
            def auth(path,bundle,commit,ref,gh,**invocation):
                self.assertNotEqual(path.parent,root);self.assertEqual(bundle.parent,path.parent);authenticated.append(path.name)
            def parse(private,*args,**kwargs):
                self.assertEqual(set(authenticated),set(subjects("amd64")))
                name=next(n for n in subjects("amd64") if n.endswith(".pkg"));(root/name).write_bytes(b"changed outside snapshot")
                self.assertEqual((private/name).read_bytes(),b"not parsed before authentication")
                return {"mocked":True}
            with patch("verify_macos_desktop_provenance.authenticate",side_effect=auth),patch("verify_macos_desktop_provenance.validate_contents",side_effect=parse):result=verify(root,COMMIT,REF,"amd64","trusted-gh")
            self.assertEqual(result["subjectsVerified"],61);self.assertFalse(result["localTargetExecution"])
    def test_first_and_last_signature_failure_stop_before_parsing(self):
        for failed in (1,61):
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder);self.fixture(root);calls=[]
                def invoke(*args,**kwargs):
                    calls.append(args[0])
                    if len(calls)==failed:raise subprocess.CalledProcessError(1,args[0],stderr=b"private child error")
                    return subprocess.CompletedProcess(args[0],0)
                with patch("verify_macos_desktop_provenance.subprocess.run",side_effect=invoke),patch("verify_macos_desktop_provenance.validate_contents") as contents:
                    with self.assertRaisesRegex(ValueError,"cryptographic"):verify(root,COMMIT,REF,"amd64","trusted-gh")
                    contents.assert_not_called();self.assertEqual(len(calls),failed)
    def test_missing_extra_linked_and_wrong_target_inputs_fail_closed(self):
        for kind in ("missing","extra","link","wrong-target"):
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder);self.fixture(root);name=next(n for n in subjects("amd64") if n.endswith(".pkg"))
                if kind=="missing":(root/name).unlink()
                elif kind=="extra":(root/"unexpected").write_bytes(b"extra")
                elif kind=="link":
                    target=root/"outside";target.write_bytes((root/name).read_bytes());(root/name).unlink();(root/name).hardlink_to(target)
                with patch("verify_macos_desktop_provenance.authenticate") as auth:
                    with self.assertRaises(ValueError):verify(root,COMMIT,REF,"arm64" if kind=="wrong-target" else "amd64","trusted-gh")
                    auth.assert_not_called()
    def test_caller_run_identity_is_checked_after_all_subject_authentication(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);self.fixture(root)
            with patch("verify_macos_desktop_provenance.authenticate") as auth,patch("verify_macos_desktop_provenance.validate_contents",return_value={"lifecycleRunID":"7"}):
                with self.assertRaisesRegex(ValueError,"native run"):verify(root,COMMIT,REF,"amd64","trusted-gh",run_id="8")
                self.assertEqual(auth.call_count,61)

    def test_approved_attempt_must_match_every_verified_certificate_before_parsing(self):
        prefix="https://github.com/Yunushan/accessweaver/actions/runs/7/attempts/"
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);self.fixture(root)
            for final_uri in (prefix+"2", prefix+"1", prefix.replace("/7/", "/8/")+"2", "null"):
                with self.subTest(final_uri=final_uri):
                    calls=[]
                    def invoke(command,**kwargs):
                        calls.append(command)
                        self.assertEqual(command.count("--format"), 1)
                        self.assertEqual(command[-4:], ["--format", "json", "--jq", ".[] | .verificationResult.signature.certificate.runInvocationURI"])
                        uri=final_uri if len(calls)==61 else prefix+"2"
                        return subprocess.CompletedProcess(command,0,stdout=uri+"\n")
                    with patch("verify_macos_desktop_provenance.subprocess.run", side_effect=invoke), patch("verify_macos_desktop_provenance.validate_contents", return_value={"lifecycleRunID":"7"}) as contents:
                        if final_uri == prefix+"2":
                            result=verify(root,COMMIT,REF,"amd64","trusted-gh",run_id="7",run_attempt="2",go_version="go1.27.5")
                            self.assertEqual(result["attestationRunAttempt"],"2")
                            self.assertEqual(contents.call_args.kwargs,{"run_attempt":"2","go_version":"go1.27.5"})
                        else:
                            with self.assertRaisesRegex(ValueError,"approved GitHub Actions run or attempt"):
                                verify(root,COMMIT,REF,"amd64","trusted-gh",run_id="7",run_attempt="2",go_version="go1.27.5")
                            contents.assert_not_called()
                        self.assertEqual(len(calls),61)

    def test_attempt_pin_checks_every_lifecycle_report(self):
        reports=[{"runAttempt":"2"} for _ in range(3)]
        validate_lifecycle_attempt("2",*reports)
        for i in range(len(reports)):
            for bad in ({}, {"runAttempt":"1"}, {"runAttempt":2}):
                with self.subTest(report=i,bad=bad), self.assertRaisesRegex(ValueError,"lifecycle reports"):
                    validate_lifecycle_attempt("2",*reports[:i],bad,*reports[i+1:])
    def test_real_rejection_protocol_brackets_all_five_changed_choices(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);path=root/"p.pkg";path.write_bytes(b"candidate");calls=[]
            def invoke(command,**kwargs):
                calls.append(command)
                if len(calls)==6:self.assertEqual(Path(command[3]).read_bytes(),b"candidatechanged")
                return subprocess.CompletedProcess(command,0 if len(calls) in (1,7) else 1)
            with patch("verify_macos_desktop_provenance.subprocess.run",side_effect=invoke):result=check_rejections(path,root/PROVENANCE_BUNDLE,COMMIT,REF,"trusted-gh")
            self.assertEqual(calls[0],calls[-1]);self.assertEqual(len(result["rejected"]),5)

if __name__=="__main__":unittest.main()
