"""Failure context must keep the original error and exclude private fixture data."""
from contextlib import contextmanager
import ast
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import ModuleType,SimpleNamespace
import unittest
from unittest.mock import Mock,patch

ROOT=Path(__file__).resolve().parents[1]


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value


diagnostics=module('witness_cli_diagnostics',ROOT/'research/continuity-reference-app/tests/witness_cli_diagnostics.py')


@unittest.skipUnless(os.name=='posix','the independent witness CLI supports POSIX hosts')
class DiagnosticFiles(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.parent=Path(self.temp.name);self.root=self.parent/'fixture';self.root.mkdir(mode=0o700)
        descriptor=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        self.diagnostic=diagnostics.FailureDiagnostics(descriptor);self.addCleanup(self.diagnostic.close)

    def service(self,*,before=None,after=0,cleanup=None):
        process=SimpleNamespace(pid=73,poll=Mock(side_effect=[before,after]))
        return SimpleNamespace(label='witness-native-service',process=process,result=None,
                               stop=Mock(side_effect=cleanup))

    def report(self,service,error=None):
        error=TimeoutError('original timeout') if error is None else error
        self.diagnostic.finish(error,[service])
        return error,[json.loads(n.removeprefix('WITNESS_CLI_FAILURE ')) for n in error.__notes__]

    def test_logs_use_pinned_parent_and_only_fixed_public_streams(self):
        (self.root/'witness-native-service.stdout').write_bytes(b'original service\n')
        (self.root/'witness-native-service.stderr').write_bytes(b'')
        (self.root/'witness-signer').write_bytes(b'PRIVATE KEY CANARY')
        self.root.rename(self.parent/'original');self.root.mkdir(mode=0o700)
        (self.root/'witness-native-service.stdout').write_bytes(b'REPLACEMENT CANARY')
        _,rows=self.report(self.service())
        encoded=json.dumps(rows)
        self.assertIn('original service',encoded)
        self.assertNotIn('PRIVATE KEY CANARY',encoded);self.assertNotIn('REPLACEMENT CANARY',encoded)
        process=rows[-1]['processes'][0]
        self.assertIsNone(process['exit_before_cleanup']);self.assertEqual(process['exit_after_cleanup'],0)

    def test_symlink_hardlink_and_unknown_leaf_never_export_target(self):
        secret=self.parent/'private';secret.write_bytes(b'PRIVATE CANARY')
        stdout=self.root/'witness-native-service.stdout';stdout.symlink_to(secret)
        stderr=self.root/'witness-native-service.stderr';os.link(secret,stderr)
        self.assertIn('unavailable',self.diagnostic.read('../private'))
        self.assertIn('unavailable',self.diagnostic.read('witness-signer'))
        _,rows=self.report(self.service())
        self.assertNotIn('PRIVATE CANARY',json.dumps(rows))
        logs=rows[-1]['processes'][0]
        self.assertIn('unavailable',logs['stdout']);self.assertIn('unavailable',logs['stderr'])

    def test_bounded_log_marks_truncation_and_escapes_control_bytes(self):
        (self.root/'witness-native-service.stdout').write_bytes(b'\x1b\n'+b'x'*(diagnostics.LOG_BYTES*2))
        error,rows=self.report(self.service())
        stream=rows[-1]['processes'][0]['stdout']
        self.assertTrue(stream['truncated']);self.assertEqual(stream['bytes_observed'],diagnostics.LOG_BYTES+1)
        self.assertEqual(len(stream['text']),diagnostics.LOG_BYTES)
        self.assertNotIn('\x1b',error.__notes__[-1]);self.assertNotIn('\n',error.__notes__[-1])

    def test_cleanup_error_is_secondary_and_no_success_is_fabricated(self):
        primary=TimeoutError('original timeout');service=self.service(before=7,after=7,cleanup=ValueError('dead'))
        error,rows=self.report(service,primary)
        self.assertIs(error,primary);service.stop.assert_called_once_with()
        self.assertEqual(rows[0]['event'],'cleanup-failed')
        self.assertEqual(rows[-1]['processes'][0]['exit_before_cleanup'],7)
        self.assertIsNone(service.result)

    def test_cleanup_failure_without_primary_remains_a_failure(self):
        failure=ValueError('service failure');service=self.service(cleanup=failure)
        with self.assertRaises(ValueError) as caught:self.diagnostic.finish(None,[service])
        self.assertIs(caught.exception,failure)

    def test_success_has_no_diagnostic_output_or_log_read(self):
        service=self.service()
        with patch.object(self.diagnostic,'read',side_effect=AssertionError('success read logs')):
            self.diagnostic.finish(None,[service])
        service.stop.assert_called_once_with()

    def test_failed_note_sink_cannot_replace_primary(self):
        primary=TimeoutError('original timeout')
        with patch.object(diagnostics.json,'dumps',side_effect=OSError('diagnostic output failed')):
            self.diagnostic.finish(primary,[self.service(cleanup=ValueError('cleanup failed'))])
        self.assertFalse(hasattr(primary,'__notes__'))

    def test_successful_exit_cannot_hide_a_cleanup_failure(self):
        for code in (None,0,1):
            with self.subTest(code=code):
                try:raise SystemExit(code)
                except SystemExit as error:
                    self.assertIs(diagnostics.primary_failure(),error if code==1 else None)

    def test_roster_and_replacement_profiles_capture_original_process_without_stopping_it(self):
        for profile,label in [('roster','survivor-after-replacement'),('replacement','new-native-service')]:
            with self.subTest(profile=profile):
                descriptor=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                capture=diagnostics.FailureDiagnostics(descriptor,profile)
                (self.root/(label+'.stdout')).write_bytes(b'original listening receipt')
                (self.root/(label+'.stderr')).write_bytes(b'')
                process=SimpleNamespace(pid=83,poll=Mock(side_effect=[None,0]))
                service=SimpleNamespace(label=label,process=process,stop=Mock())
                unknown=SimpleNamespace(label='private-signer',process=Mock())
                failure=TimeoutError('connection invocation deadline')
                observed=capture.before_cleanup(failure,[service,unknown])
                self.assertEqual(process.poll.call_count,1);service.stop.assert_not_called()
                unknown.process.poll.assert_not_called()
                self.assertIn('unavailable',capture.read('witness-native-service.stdout'))
                capture.after_cleanup(failure,observed)
                service.stop.assert_not_called()
                report=json.loads(failure.__notes__[-1].removeprefix('WITNESS_CLI_FAILURE '))
                self.assertEqual(report['processes'][0]['label'],label)
                self.assertEqual(report['processes'][0]['stdout']['text'],'original listening receipt')
                self.assertIsNone(report['processes'][0]['exit_before_cleanup'])
                self.assertEqual(report['processes'][0]['exit_after_cleanup'],0)
                self.assertIsNone(capture.directory_fd)


class HostFixtureCleanup(unittest.TestCase):
    def execute(self,name,*,primary,cleanup=None,retention=None):
        # Execute the actual fixture's finalizer without provisioning a signer or
        # network service. A secondary failure must not hide the original command.
        path=ROOT/'research/continuity-reference-app/tests'/(name+'.py')
        tree=ast.parse(path.read_text())
        finalizer=next(node.finalbody for node in tree.body if isinstance(node,ast.Try) and node.finalbody)
        code=compile(ast.fix_missing_locations(ast.Module(body=finalizer,type_ignores=[])),str(path),'exec')
        probe=SimpleNamespace(close=Mock(side_effect=cleanup),rows=[])
        collector=SimpleNamespace(before_cleanup=Mock(return_value=['observed']),after_cleanup=Mock())
        save=Mock(side_effect=retention)
        namespace=dict(primary_failure=diagnostics.primary_failure,note=diagnostics.note,diagnostics=collector,
            services=[],receiver=None,witness=None,probe=probe,host=None,recording=None,
            result={'completed':True},run=SimpleNamespace(rows=[]),refusals=[],root=Path('/fixture'),save=save)
        if primary is None:
            exec(code,namespace)
        else:
            try:raise primary
            finally:exec(code,namespace)
        return namespace,collector

    def test_roster_and_replacement_keep_primary_after_cleanup_and_retention_fail(self):
        for fixture in ('host_roster','host_replacement'):
            for secondary in ('cleanup','retention'):
                with self.subTest(fixture=fixture,secondary=secondary):
                    primary=TimeoutError('original invocation deadline')
                    with self.assertRaises(TimeoutError) as caught:
                        self.execute(fixture,primary=primary,**{secondary:OSError('secondary failure')})
                    self.assertIs(caught.exception,primary)
                    expected='fixture-cleanup-failed' if secondary=='cleanup' else 'result-retention-failed'
                    self.assertTrue(any(expected in note for note in primary.__notes__))

    def test_clean_success_and_successful_body_with_failed_cleanup_remain_distinct(self):
        for fixture in ('host_roster','host_replacement'):
            with self.subTest(fixture=fixture):
                namespace,collector=self.execute(fixture,primary=None)
                self.assertTrue(namespace['result']['completed'])
                namespace['save'].assert_called_once()
                collector.after_cleanup.assert_called_once_with(None,['observed'])
                with self.assertRaisesRegex(RuntimeError,'fixture cleanup failed'):
                    self.execute(fixture,primary=None,cleanup=OSError('actual cleanup failure'))
                failure=OSError('actual result write failure')
                with self.assertRaises(OSError) as caught:
                    self.execute(fixture,primary=None,retention=failure)
                self.assertIs(caught.exception,failure)


class RekeyPhases(unittest.TestCase):
    def setUp(self):
        # Load this CLI's orchestration without selecting a cryptographic backend.
        # Actual signatures, stores and both peers run in native_exchange.py.
        package=ModuleType('diagnostic_session');package.__path__=[]
        files=ModuleType('diagnostic_session.cli_files');files.read_file=Mock();files.public=Mock()
        connection=ModuleType('diagnostic_session.connection')
        class RekeyConfirmed:
            def __init__(self,epoch):self.epoch=epoch
        connection.RekeyConfirmed=RekeyConfirmed;self.confirmed=RekeyConfirmed
        run_module=ModuleType('diagnostic_session.connection_run');run_module.ExchangeLimit=RuntimeError
        modules={m.__name__:m for m in (package,files,connection,run_module)}
        patcher=patch.dict(sys.modules,modules);patcher.start();self.addCleanup(patcher.stop)
        self.cli=module('diagnostic_session.session_cli',ROOT/'research/continuity-openssl-peer/qperiapt_continuity_reference/session_cli.py')
        self.args=SimpleNamespace(target=1,exchanges=8,timeout=30)

    def execute(self,failing_phase=None):
        failure=TimeoutError('connection invocation deadline')
        run=SimpleNamespace(deadline=45.0,cancellation=object(),check=Mock())
        prepared=SimpleNamespace(request=b'original request')
        owner=SimpleNamespace(prepare_rekey=Mock(return_value=prepared),
                              complete_rekey=Mock(return_value=self.confirmed(1)))
        transport=Mock(return_value=b'original reply');opens=[]
        @contextmanager
        def opened(*args):
            opens.append(args)
            if failing_phase==('open-before-prepare' if len(opens)==1 else 'open-before-complete'):raise failure
            yield owner
        if failing_phase=='prepare':owner.prepare_rekey.side_effect=failure
        if failing_phase=='complete':owner.complete_rekey.side_effect=failure
        if failing_phase=='transport':transport.side_effect=failure
        if failing_phase=='result-admission':run.check.side_effect=[None,None,failure]
        with patch.object(self.cli,'opened_connection',opened),patch.object(self.cli.time,'monotonic',side_effect=[15.0,45.1]):
            if failing_phase is None:
                result=self.cli.rekey(self.args,b'client',b'session',transport,run,None)
                self.assertEqual(result,dict(session=b'session',epoch=1,exchanges=1))
            else:
                with self.assertRaises(TimeoutError) as caught:
                    self.cli.rekey(self.args,b'client',b'session',transport,run,None)
                self.assertIs(caught.exception,failure)
                self.assertIn('phase='+failing_phase,failure.__notes__[0])
                self.assertIn('target=1',failure.__notes__[0])
                self.assertIn('elapsed_ms=30100',failure.__notes__[0])
                self.assertIn('invocation_timeout_ms=30000',failure.__notes__[0])
        self.assertEqual(run.deadline,45.0)
        self.assertLessEqual(transport.call_count,1);self.assertLessEqual(len(opens),2)
        if transport.called:transport.assert_called_once_with(b'original request',45.0,run.cancellation)

    def test_timeout_at_each_existing_stage_keeps_error_deadline_and_no_retry(self):
        for stage in ('open-before-prepare','prepare','transport','open-before-complete','complete','result-admission'):
            with self.subTest(stage=stage):self.execute(stage)

    def test_success_keeps_exact_result_and_original_transport_arguments(self):self.execute()


if __name__=='__main__':unittest.main()
